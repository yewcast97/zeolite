package orchestrator

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/client"

	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
	"zeolite/internal/sandboximage"
)

const (
	roleGatekeeper  = "gatekeeper"
	roleWorkstation = "workstation"

	// sandboxHostname is what every sandbox calls itself.
	sandboxHostname = "sandbox"

	// workstationPids bounds the processes of a workstation, so that a
	// runaway agent exhausts its own sandbox and not the VM.
	workstationPids = 4096

	readyTimeout = 30 * time.Second
	// gateOpenTimeout is how long a sandbox's gate has to open before
	// its workstation's image is built by way of it.
	gateOpenTimeout = 30 * time.Second

	maxTunStderrLine    = 4 << 10
	maxReportedSessions = 64
	maxMCPMethodRunes   = 128
	maxMCPSummaryRunes  = 280
	maxFallbackMemLimit = uint64(1) << 50
)

var timezoneTimeout = 30 * time.Second

// pod is a running sandbox.
type pod struct {
	cfg sandbox.Config
	// sharedFolder is the Shared Folder the workstation mounts, as its
	// path on the Mac, empty for none.
	sharedFolder string
	// daemonPacks are the enabled packs that run a DaemonProcess.
	daemonPacks map[string]bool
	// mcpServers are the MCP servers configured for this sandbox.
	mcpServers map[string]bool
	// stop ends the pod's goroutines and its heartbeat stream.
	stop context.CancelFunc
	// startDone, when non-nil, is closed when Start finishes its setup
	// body (before Start's own error-path teardown runs) so Stop waits
	// for any in-flight ContainerCreate/Carry to settle before teardown.
	startDone chan struct{}

	mu sync.Mutex
	// gatekeeper and workstation are write-once container IDs set right
	// after ContainerCreate succeeds and never mutated afterwards.
	gatekeeper  string // container ID
	workstation string // container ID
	// gkCreating and wsCreating record that ContainerCreate has been
	// invoked for that container so teardown can clean up by name if Stop
	// canceled ContainerCreate after the daemon created the container.
	gkCreating         bool
	wsCreating         bool
	gatekeeperRemoved  bool
	workstationRemoved bool
	// workstationReady is true once the workstation container has started.
	workstationReady bool
	// carrier carries the sandbox's traffic on the Mac, nil until the
	// gatekeeper started.
	carrier Carrier
	// beatNow asks for a heartbeat at once, without waiting for the next.
	beatNow chan struct{}
	// linkDone, when non-nil, is closed when the Link handler returns.
	linkDone chan struct{}
	// sessions are the IDs of the Terminal Sessions that are open in the
	// workstation: the ones the app opened there, and has not closed.
	sessions map[string]bool
	status    sandbox.Status
	stopping  bool
	suspended bool
	// inUse is the Interface in use as the sandbox's Carrier last
	// reported it: what the next heartbeat tells the gatekeeper.
	inUse sandbox.CarrierReport
	// gate is what the gatekeeper last said of the gate, and gateSaid is
	// closed when it says more. gone is closed when the gatekeeper is
	// heard from no more.
	gate         sandbox.GateTelemetry
	gateReceived bool
	gateSaid     chan struct{}
	gone         chan struct{}

	// teardownMu serializes teardown on this pod so concurrent callers
	// wait for one in-flight teardown. Once all containers are removed,
	// tornDown becomes true and later calls are no-ops.
	teardownMu       sync.Mutex
	teardownInFlight chan struct{}
	tornDown         bool
}

// claimStop atomically marks p as stopping and reports whether this caller
// is the first to claim stopping.
func (p *pod) claimStop() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopping {
		return false
	}
	p.stopping = true
	return true
}

func (p *pod) isStopping() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stopping
}

// Carrier is a sandbox's Carrier as the orchestrator uses it: the
// program on the Mac that carries the sandbox's traffic.
type Carrier interface {
	// Judge passes on what the gatekeeper last said of the gate, and
	// which Interface in use it has taken note of.
	Judge(sandbox.CarrierJudgement)
	// Lock synchronously ends every flow at the Carrier and waits
	// briefly for confirmation before returning.
	Lock()
	// Unlock lifts the suspend latch set by Lock so subsequent
	// judgements may open or hold the Carrier again.
	Unlock()
	// Stop ends the Carrier, and with it every connection it holds.
	Stop()
}

// StartOptions is what a sandbox needs from the Mac while it runs.
type StartOptions struct {
	// ConditionsMet is asked, for every heartbeat, whether the sandbox's
	// Host Conditions hold.
	ConditionsMet func() bool
	// PhysicalExits is asked for this Mac's physical exit addresses, and
	// whether they are known, for every heartbeat while the Interface in
	// use expects those, or any exit address but those. beside is the
	// interface that is not counted among this Mac's physical Interfaces:
	// the Interface in use where any but physical is expected, and none
	// where physical is. It must not wait. Without it they are not known.
	PhysicalExits func(beside string) (addrs []string, known bool)
	// Carry starts the sandbox's Carrier on its Packet stream, whose
	// bytes the orchestrator hands over unread. report is told the
	// Interface in use each time it changes, and ended that the Carrier
	// is gone, which is the end of the sandbox. A sandbox with a network
	// does not start without it.
	Carry func(cfg sandbox.CarrierConfig, stream io.ReadWriteCloser, report func(sandbox.CarrierReport), ended func(error)) (Carrier, error)
	// SharedFolder is the Shared Folder the sandbox is given, as its path
	// on the Mac, empty for a sandbox that has none. The VM mounts the
	// root that holds it, and the workstation sees it at
	// sandbox.SharedFolderPath.
	SharedFolder string
	// Link serves the sandbox's Link on its stream, whose bytes the
	// orchestrator hands over unread, and returns when the stream ends.
	// Without it the sandbox has no Link: nothing in its workstation
	// then asks anything of the app.
	Link func(stream io.ReadWriteCloser)
}

// Start creates and starts a sandbox. It returns once the workstation
// runs; the gate's state follows in Updates.
func (o *Orchestrator) Start(ctx context.Context, cfg sandbox.Config, packs []pack.Manifest, opts StartOptions) (err error) {
	if errs := cfg.Validate(); len(errs) > 0 {
		return errs[0]
	}
	if o.cpus > 0 && cfg.Resources.CPUs > float64(o.cpus) {
		return fmt.Errorf("the sandbox asks for %g CPUs, and the VM has %d", cfg.Resources.CPUs, o.cpus)
	}
	daemonPacks := map[string]bool{}
	mcpServers := map[string]bool{sandbox.StateServer: true}
	if cfg.HostTools.Enabled {
		mcpServers[sandbox.HostToolServer] = true
	}
	for _, m := range packs {
		if m.DaemonProcess != nil {
			daemonPacks[m.Name] = true
		}
		if m.MCPBridge != nil {
			mcpServers[m.MCPBridge.Name] = true
		}
	}

	o.mu.Lock()
	if _, running := o.running[cfg.ID]; running {
		o.mu.Unlock()
		return fmt.Errorf("sandbox %s is already running", cfg.Name)
	}
	if o.removingHome[cfg.ID] {
		o.mu.Unlock()
		return fmt.Errorf("sandbox %s's Home is being deleted", cfg.Name)
	}
	if o.running == nil {
		o.running = map[string]*pod{}
	}
	podCtx, stop := context.WithCancel(context.Background())
	p := &pod{
		cfg:          cfg,
		sharedFolder: opts.SharedFolder,
		daemonPacks:  daemonPacks,
		mcpServers:   mcpServers,
		stop:         stop,
		startDone:    make(chan struct{}),
		suspended:    o.suspendedState,
		gateSaid:     make(chan struct{}),
		gone:         make(chan struct{}),
	}
	o.running[cfg.ID] = p
	o.mu.Unlock()

	// Link Start's Docker context to podCtx so Stop cancels an in-flight
	// Start promptly.
	startCtx, cancelStart := context.WithCancel(ctx)
	defer cancelStart()
	stopStart := context.AfterFunc(podCtx, cancelStart)
	defer stopStart()

	o.setStatus(p, sandbox.Status{State: sandbox.StateStarting})
	// Runs LAST (after startDone is closed below) so self-teardown never
	// deadlocks waiting on p.startDone.
	defer func() {
		if err == nil {
			return
		}
		// If Stop or a fault handler already claimed stopping, it owns
		// teardown and the terminal status: never overwrite StateStopped
		// with StateError.
		if !p.claimStop() {
			return
		}
		teardownErr := o.teardown(context.WithoutCancel(ctx), p)
		why := err.Error()
		if teardownErr != nil {
			why = why + "; " + teardownErr.Error()
		}
		o.setTerminalStatus(p, sandbox.Status{State: sandbox.StateError, Error: why})
	}()
	defer close(p.startDone)

	// The backstop is checked first: it stands behind whatever is on a
	// bridge, which nothing here is asked to be.
	if err := o.verifyBackstop(startCtx); err != nil {
		return err
	}
	workstationImage, err := sandboximage.Workstation(o.arch, packs)
	if err != nil {
		return err
	}
	// What an earlier run of this sandbox left, if anything.
	if err := o.removeContainersByName(startCtx, cfg.ID); err != nil {
		return fmt.Errorf("removing leftover containers: %w", err)
	}

	gatekeeperImage, err := o.ensureGatekeeperImage(startCtx)
	if err != nil {
		return err
	}
	timezone := cfg.Clock.Timezone
	tz, err := o.startGatekeeper(startCtx, podCtx, p, gatekeeperImage.Tag, opts)
	if err != nil {
		return err
	}
	if cfg.Clock.Timezone == sandbox.TimezoneAuto {
		timezone = tz
	}

	// The workstation's image is built only now, where it is not there:
	// in the namespace of a gatekeeper whose ruleset was just verified,
	// so that its steps leave as the sandbox will, or not at all.
	if err := o.ensureWorkstationImage(startCtx, podCtx, p, workstationImage); err != nil {
		return err
	}
	// The workstation is created against that gatekeeper, in the
	// namespace it joins.
	if err := o.startWorkstation(startCtx, podCtx, p, workstationImage.Tag, timezone, packs); err != nil {
		return err
	}
	if opts.Link != nil {
		if err := o.serveLink(startCtx, podCtx, p, opts.Link); err != nil {
			return err
		}
	}
	if p.isStopping() {
		return context.Canceled
	}
	return nil
}

// SharedFolderMounted reports whether a sandbox that is starting or
// running mounts the Shared Folder at this path on the Mac, or is about
// to.
func (o *Orchestrator) SharedFolderMounted(path string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, p := range o.running {
		if p.sharedFolder != "" && p.sharedFolder == path {
			return true
		}
	}
	return false
}

// SetSuspended says that the Mac is about to sleep, or has woken. While
// it is suspended every gate is locked, at once: local Carriers are
// locked synchronously (waiting for confirmation), and heartbeats say
// that the Host Conditions do not hold, whatever they are. After it
// wakes they are evaluated afresh.
func (o *Orchestrator) SetSuspended(suspended bool) {
	o.mu.Lock()
	o.suspendedState = suspended
	o.suspendEpoch.Add(1)
	o.suspended.Store(suspended)
	pods := make([]*pod, 0, len(o.running))
	for _, p := range o.running {
		pods = append(pods, p)
	}
	o.mu.Unlock()
	var wg sync.WaitGroup
	for _, p := range pods {
		p.mu.Lock()
		p.suspended = suspended
		carrier := p.carrier
		p.mu.Unlock()
		if carrier != nil {
			if suspended {
				wg.Add(1)
				go func(c Carrier) {
					defer wg.Done()
					c.Lock()
				}(carrier)
			} else {
				carrier.Unlock()
			}
		}
	}
	wg.Wait()
	o.BeatNow()
}

// BeatNow sends every running sandbox's gatekeeper a heartbeat at once,
// without waiting for the next: what a heartbeat says has changed.
func (o *Orchestrator) BeatNow() {
	o.mu.Lock()
	pods := make([]*pod, 0, len(o.running))
	for _, p := range o.running {
		pods = append(pods, p)
	}
	o.mu.Unlock()
	for _, p := range pods {
		p.mu.Lock()
		beatNow := p.beatNow
		p.mu.Unlock()
		if beatNow != nil {
			select {
			case beatNow <- struct{}{}:
			default:
			}
		}
	}
}

// heartbeat is what a sandbox's gatekeeper is told now: whether its
// Host Conditions hold, the Interface in use as its Carrier last
// reported it, and, where that Interface expects this Mac's physical
// exit address or any but it, which those are.
func (o *Orchestrator) heartbeat(p *pod, opts StartOptions) sandbox.Heartbeat {
	// While the Mac is going to sleep nothing may pass: what it wakes up
	// to may be another network. Snapshot suspendEpoch before reading
	// host state and re-verify afterwards so a suspend/wake transition
	// mid-heartbeat always fails closed.
	epoch := o.suspendEpoch.Load()
	met := !o.suspended.Load() && (opts.ConditionsMet == nil || opts.ConditionsMet())
	// A pair the gatekeeper has not seen ends the lease.
	p.mu.Lock()
	inUse := p.inUse
	p.mu.Unlock()
	h := sandbox.Heartbeat{HostConditionsMet: met, Interface: inUse.Interface, InterfaceChange: inUse.InterfaceChange}
	// This Mac's physical exit addresses are read only for a sandbox that
	// leaves by an Interface that expects them: for no other is a probe
	// sent from this Mac's physical Interfaces.
	if opts.PhysicalExits != nil && inUse.Interface != "" {
		for _, ifc := range p.cfg.AllowedInterfaces {
			if ifc.Name != inUse.Interface {
				continue
			}
			switch {
			case ifc.AnyExitAddressButPhysical:
				// The Interface in use is expected to be a Virtual Interface
				// leading elsewhere; the Host Watchdog fails closed if it is
				// itself a Physical Interface.
				h.PhysicalExitAddresses, h.PhysicalExitKnown = opts.PhysicalExits(inUse.Interface)
			case ifc.PhysicalExitAddress:
				// Every one of this Mac's physical Interfaces counts,
				// the Interface in use among them where it is one.
				h.PhysicalExitAddresses, h.PhysicalExitKnown = opts.PhysicalExits("")
			}
		}
	}
	if o.suspended.Load() || o.suspendEpoch.Load() != epoch {
		h.HostConditionsMet = false
		h.PhysicalExitAddresses = nil
		h.PhysicalExitKnown = false
	}
	return h
}

// Stop removes a sandbox's containers and ends its Carrier. Every
// process goes with them, and /dev/shm, which is memory, and /tmp, a
// volume that Docker made with the workstation and removes with it. Its
// Home, which is on the VM's disk too, and its Shared Folder, which is
// on the Mac's, stay. If container removal fails, the sandbox stays
// registered and enters StateError so SharedFolderMounted remains true,
// RemoveHome refuses, and Stop can be retried.
func (o *Orchestrator) Stop(ctx context.Context, sandboxID string) {
	o.mu.Lock()
	p := o.running[sandboxID]
	o.mu.Unlock()
	if p == nil {
		return
	}
	p.claimStop()
	if err := o.teardown(ctx, p); err != nil {
		o.setTerminalStatus(p, sandbox.Status{State: sandbox.StateError, Error: err.Error()})
		return
	}
	o.setTerminalStatus(p, sandbox.Status{State: sandbox.StateStopped})
}

// teardown stops p's goroutines, removes p's own containers by ID, stops
// its Carrier, waits for its Link handler to return, and forgets p only
// if all removals succeeded and o.running still holds p.
func (o *Orchestrator) teardown(ctx context.Context, p *pod) error {
	p.mu.Lock()
	p.stopping = true
	p.mu.Unlock()
	if p.stop != nil {
		p.stop()
	}

	for {
		p.teardownMu.Lock()
		if p.tornDown {
			p.teardownMu.Unlock()
			return nil
		}
		if p.teardownInFlight != nil {
			wait := p.teardownInFlight
			p.teardownMu.Unlock()
			<-wait
			continue
		}
		inFlight := make(chan struct{})
		p.teardownInFlight = inFlight
		p.teardownMu.Unlock()

		err := o.runTeardown(ctx, p)

		p.teardownMu.Lock()
		if err == nil {
			p.tornDown = true
		}
		p.teardownInFlight = nil
		close(inFlight)
		p.teardownMu.Unlock()
		return err
	}
}

func (o *Orchestrator) ownsRunning(p *pod) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.running[p.cfg.ID] == p
}

func (o *Orchestrator) runTeardown(ctx context.Context, p *pod) error {
	baseCtx := context.WithoutCancel(ctx)
	// Wait for Start's setup body to exit (after p.stop() canceled
	// podCtx/startCtx) so any in-flight ContainerCreate, Carry, or
	// serveLink has settled before we snapshot resources to clean up.
	if p.startDone != nil {
		<-p.startDone
	}

	p.mu.Lock()
	ws, wsRemoved, wsCreating := p.workstation, p.workstationRemoved, p.wsCreating
	gk, gkRemoved, gkCreating := p.gatekeeper, p.gatekeeperRemoved, p.gkCreating
	carrier := p.carrier
	p.carrier = nil
	linkDone := p.linkDone
	p.mu.Unlock()

	var errs []error
	// Remove workstation first: a workstation must never outlive its gatekeeper.
	wsTarget := ""
	if !wsRemoved {
		switch {
		case ws != "":
			wsTarget = ws
		case wsCreating && o.ownsRunning(p):
			// Stop canceled ContainerCreate mid-flight; while o.running
			// still holds p, no newer pod can share this sandbox name.
			wsTarget = WorkstationContainer(p.cfg.ID)
		}
	}
	if wsTarget != "" {
		if err := o.removeContainerWithTimeout(baseCtx, wsTarget); err != nil && !cerrdefs.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("removing the workstation: %w", err))
		} else {
			p.mu.Lock()
			p.workstationRemoved = true
			p.workstationReady = false
			p.mu.Unlock()
		}
	}

	gkTarget := ""
	if !gkRemoved {
		switch {
		case gk != "":
			gkTarget = gk
		case gkCreating && o.ownsRunning(p):
			gkTarget = GatekeeperContainer(p.cfg.ID)
		}
	}
	if gkTarget != "" {
		if err := o.removeContainerWithTimeout(baseCtx, gkTarget); err != nil && !cerrdefs.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("removing the gatekeeper: %w", err))
		} else {
			p.mu.Lock()
			p.gatekeeperRemoved = true
			p.mu.Unlock()
		}
	}
	// With the gatekeeper gone the Packet stream has ended, and the
	// Carrier with it. It is told all the same.
	if carrier != nil {
		carrier.Stop()
	}
	// Wait for the Link handler (and any Host Tools it serves) to finish
	// shutting down before teardown returns.
	if linkDone != nil {
		<-linkDone
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	o.mu.Lock()
	if o.running[p.cfg.ID] == p {
		delete(o.running, p.cfg.ID)
	}
	o.mu.Unlock()
	return nil
}

// removeContainersByName removes any leftover containers for sandboxID
// before a new start, the workstation first. Each removal gets its own
// bounded deadline and non-NotFound errors are collected and returned.
func (o *Orchestrator) removeContainersByName(ctx context.Context, sandboxID string) error {
	var errs []error
	for _, name := range []string{WorkstationContainer(sandboxID), GatekeeperContainer(sandboxID)} {
		if err := o.removeContainerWithTimeout(ctx, name); err != nil && !cerrdefs.IsNotFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (o *Orchestrator) removeContainerWithTimeout(baseCtx context.Context, target string) error {
	rCtx, cancel := context.WithTimeout(baseCtx, containerRemoveTimeout)
	defer cancel()
	return o.removeContainer(rCtx, target)
}

// removeContainer removes one container of a sandbox, running or not,
// and the volumes Docker made for it alone: a workstation's /tmp. It is
// the one way a sandbox's container is removed. A volume that has a
// name is not removed with a container, whatever is asked: a Home stays.
// If another caller (such as a concurrent teardown or orphan cleanup)
// is already removing the container (HTTP 409 Conflict), removeContainer
// waits until Docker reports it gone, or retries if removal aborts.
func (o *Orchestrator) removeContainer(ctx context.Context, name string) error {
	for {
		_, err := o.docker.ContainerRemove(ctx, name, client.ContainerRemoveOptions{Force: true, RemoveVolumes: true})
		if err == nil || cerrdefs.IsNotFound(err) {
			return err
		}
		if !isRemovalInProgress(err) {
			return err
		}
		for {
			inspected, inspectErr := o.docker.ContainerInspect(ctx, name, client.ContainerInspectOptions{})
			if cerrdefs.IsNotFound(inspectErr) {
				return nil
			}
			if inspectErr == nil && (inspected.Container.State == nil || inspected.Container.State.Status != "removing") {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(50 * time.Millisecond):
			}
		}
	}
}

func isRemovalInProgress(err error) bool {
	return cerrdefs.IsConflict(err) || strings.Contains(strings.ToLower(err.Error()), "already in progress")
}

func (o *Orchestrator) notify(u sandbox.Update) {
	if o.listen != nil {
		o.listen(u)
	}
}

// setStatus records a live pod's status and tells the listener when it
// changed. Once the pod is stopping, live status updates are dropped so
// a late gate report cannot flip a stopped sandbox back to running.
func (o *Orchestrator) setStatus(p *pod, s sandbox.Status) {
	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		return
	}
	changed := p.status != s
	p.status = s
	p.mu.Unlock()
	if changed {
		o.notify(sandbox.Update{SandboxID: p.cfg.ID, Status: &s})
	}
}

// setTerminalStatus records a stopping pod's final status (StateStopped
// or StateError) and notifies the listener if it changed.
func (o *Orchestrator) setTerminalStatus(p *pod, s sandbox.Status) {
	p.mu.Lock()
	changed := p.status != s
	p.status = s
	p.mu.Unlock()
	if changed {
		o.notify(sandbox.Update{SandboxID: p.cfg.ID, Status: &s})
	}
}

func labels(sandboxID, role, instance string) map[string]string {
	if instance == "" {
		instance = defaultInstance
	}
	return map[string]string{labelSandbox: sandboxID, labelRole: role, labelInstance: instance}
}

// workstationLabels are the labels of a sandbox's workstation: the
// sandbox's ID, its role, its instance, and that the sandbox was started
// with an ACP Bridge, where it was. The label says how the workstation
// was started, which nothing in it can change: what the workstation
// itself holds of its config is the agent's to write.
func workstationLabels(cfg sandbox.Config, instance string) map[string]string {
	l := labels(cfg.ID, roleWorkstation, instance)
	if cfg.ACPBridge {
		l[labelACPBridge] = "true"
	}
	return l
}

// logConfig keeps a container's logging from ever blocking it: a
// gatekeeper that waited on a stalled log would stop judging its gate.
var logConfig = container.LogConfig{
	Type:   "json-file",
	Config: map[string]string{"mode": "non-blocking", "max-buffer-size": "1m", "max-size": "5m", "max-file": "1"},
}

// GatekeeperHostConfig returns the Docker host config for a sandbox's
// gatekeeper: no Docker network, the sandbox's resolver, NET_ADMIN alone,
// no new capabilities, a read-only root, and /dev/net/tun.
func GatekeeperHostConfig(resolver netip.Addr) *container.HostConfig {
	pids := int64(256)
	return &container.HostConfig{
		// No network of Docker's, now or later: the namespace gets
		// loopback, and the TUN device that tun makes in it.
		NetworkMode: "none",
		// Name queries go to the sandbox's resolver, from the
		// sandbox's own namespace and so through its ruleset. Naming
		// it keeps Docker from writing the VM's resolver here, and
		// the search domain keeps the VM's out too.
		DNS:       []netip.Addr{resolver},
		DNSSearch: []string{"."},
		// The sandbox's name for itself is its own address.
		ExtraHosts:     []string{sandboxHostname + ":" + sandbox.SandboxAddress.String()},
		CapDrop:        []string{"ALL"},
		CapAdd:         []string{"NET_ADMIN"},
		SecurityOpt:    []string{"no-new-privileges"},
		ReadonlyRootfs: true,
		Tmpfs:          map[string]string{"/run": "rw,noexec,nosuid,size=1m"},
		// Docker must never restart it: a restarted gatekeeper has a
		// new namespace, and whatever joined it would be ungated
		// until the rules were loaded again.
		RestartPolicy: container.RestartPolicy{Name: container.RestartPolicyDisabled},
		LogConfig:     logConfig,
		Resources: container.Resources{
			Memory:    256 << 20,
			PidsLimit: &pids,
			// The node tun makes the device through. The workstation
			// has none.
			Devices: []container.DeviceMapping{{PathOnHost: "/dev/net/tun", PathInContainer: "/dev/net/tun", CgroupPermissions: "rwm"}},
		},
	}
}

// workstationMaskedPaths preserves Docker's default masked paths while
// hiding additional VM/host hardware and kernel inventory paths.
var workstationMaskedPaths = []string{
	"/proc/asound",
	"/proc/acpi",
	"/proc/interrupts",
	"/proc/kcore",
	"/proc/keys",
	"/proc/latency_stats",
	"/proc/timer_list",
	"/proc/timer_stats",
	"/proc/sched_debug",
	"/proc/scsi",
	"/sys/firmware",
	"/sys/devices/virtual/powercap",
	"/sys/devices/virtual/dmi",
	"/proc/device-tree",
	"/proc/kallsyms",
	"/proc/modules",
	"/proc/diskstats",
	"/proc/partitions",
}

// WorkstationHostConfig returns the Docker host config for a sandbox's
// workstation: joined to its gatekeeper's network namespace, all
// capabilities dropped, no published ports, a read-only root, masked
// hardware/kernel paths, and the sandbox's mounts and resource limits.
func WorkstationHostConfig(cfg sandbox.Config, gatekeeperID string, packs []pack.Manifest, sharedFolder string) *container.HostConfig {
	pids := int64(workstationPids)
	return &container.HostConfig{
		NetworkMode:    container.NetworkMode(namespaceOf(gatekeeperID)),
		CapDrop:        []string{"ALL"},
		SecurityOpt:    []string{"no-new-privileges"},
		ReadonlyRootfs: true,
		MaskedPaths:    slices.Clone(workstationMaskedPaths),
		ShmSize:        int64(cfg.Resources.ShmMB) << 20,
		Mounts:         workstationMounts(cfg.ID, packs, sharedFolder),
		RestartPolicy:  container.RestartPolicy{Name: container.RestartPolicyDisabled},
		LogConfig:      logConfig,
		Resources: container.Resources{
			NanoCPUs:  int64(cfg.Resources.CPUs * 1e9),
			Memory:    int64(cfg.Resources.MemoryMB) << 20,
			PidsLimit: &pids,
		},
	}
}

// firstLineWriter captures the first line written to it (up to max bytes),
// delivers it once on line, discards everything written afterwards, and
// closes line on Close so an EOF with no line never hangs the waiter.
type firstLineWriter struct {
	mu   sync.Mutex
	buf  []byte
	max  int
	sent bool
	line chan string
}

func newFirstLineWriter(max int) *firstLineWriter {
	return &firstLineWriter{max: max, line: make(chan string, 1)}
}

func (w *firstLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.sent {
		return len(p), nil
	}
	if i := bytes.IndexByte(p, '\n'); i >= 0 {
		rem := w.max - len(w.buf)
		if rem > 0 {
			chunk := p[:i]
			if len(chunk) > rem {
				chunk = chunk[:rem]
			}
			w.buf = append(w.buf, chunk...)
		}
		if len(w.buf) > 0 && w.buf[len(w.buf)-1] == '\r' {
			w.buf = w.buf[:len(w.buf)-1]
		}
		w.line <- string(w.buf)
		w.buf = nil
		w.sent = true
		return len(p), nil
	}
	rem := w.max - len(w.buf)
	if rem > 0 {
		chunk := p
		if len(chunk) > rem {
			chunk = chunk[:rem]
		}
		w.buf = append(w.buf, chunk...)
	}
	return len(p), nil
}

func (w *firstLineWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.sent {
		if len(w.buf) > 0 {
			if w.buf[len(w.buf)-1] == '\r' {
				w.buf = w.buf[:len(w.buf)-1]
			}
			w.line <- string(w.buf)
			w.buf = nil
		}
		w.sent = true
		close(w.line)
	}
	return nil
}

// tunReady is how long tun has to make the sandbox's device.
const tunReady = 15 * time.Second

// startGatekeeper creates the sandbox's gatekeeper, gives its namespace
// the TUN device and starts the sandbox's Carrier on the Mac, in the
// order that leaves no moment at which the namespace has a device and
// no ruleset:
//
//  1. the gatekeeper starts with no network at all, and loads its ruleset;
//  2. the ruleset is verified, in a namespace that holds loopback alone;
//  3. tun makes the TUN device there, and its Packet stream is handed to
//     the Carrier;
//  4. the ruleset is verified again, with loopback and the device.
//
// A sandbox is on no Docker network: what it sends goes into the device,
// and from there to the Carrier or nowhere. It returns the timezone of
// the exit address when the Clock Policy asks for it.
func (o *Orchestrator) startGatekeeper(ctx, podCtx context.Context, p *pod, image string, opts StartOptions) (timezone string, err error) {
	cfg := p.cfg
	resolver, err := sandbox.ParsePublicIPv4(cfg.Gate.Resolver)
	if err != nil {
		return "", fmt.Errorf("the resolver %q: %w", cfg.Gate.Resolver, err)
	}
	if opts.Carry == nil {
		return "", errors.New("there is no Carrier to carry the sandbox's traffic")
	}

	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		return "", context.Canceled
	}
	p.gkCreating = true
	p.mu.Unlock()

	created, err := o.docker.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: GatekeeperContainer(cfg.ID),
		Config: &container.Config{
			Image: image,
			// The workstation shares these with the gatekeeper, as it
			// shares its network: its name, its hosts file and its
			// resolver file. None says anything of the Mac or the VM.
			Hostname:    sandboxHostname,
			Labels:      labels(cfg.ID, roleGatekeeper, o.instanceName()),
			OpenStdin:   true,
			StdinOnce:   true,
			AttachStdin: true,
		},
		HostConfig: GatekeeperHostConfig(resolver),
	})
	if err != nil {
		return "", fmt.Errorf("creating the gatekeeper: %w", err)
	}
	gk := created.ID
	p.mu.Lock()
	p.gatekeeper = gk
	stopping := p.stopping
	p.mu.Unlock()
	if stopping {
		return "", context.Canceled
	}

	// The heartbeat stream is attached before the container starts, so
	// that its first line is the config.
	stream, err := o.docker.ContainerAttach(ctx, gk, client.ContainerAttachOptions{Stream: true, Stdin: true})
	if err != nil {
		return "", fmt.Errorf("attaching to the gatekeeper: %w", err)
	}
	context.AfterFunc(podCtx, func() {
		stream.Close() // the end of the stream locks the gate for good
	})
	if _, err := o.docker.ContainerStart(ctx, gk, client.ContainerStartOptions{}); err != nil {
		return "", fmt.Errorf("starting the gatekeeper: %w", err)
	}

	gkConfig := sandbox.GatekeeperConfig{
		Resolver:          resolver.String(),
		AllowedInterfaces: cfg.AllowedInterfaces,
		ProbeURLs:         cfg.Gate.ProbeURLs,
		ProbePin:          cfg.Gate.ProbePin,
		Hold:              cfg.Gate.Hold,
	}
	if cfg.Clock.Timezone == sandbox.TimezoneAuto {
		gkConfig.TimezoneProbeURL = cfg.Clock.TimezoneProbeURL
	}
	line, _ := json.Marshal(gkConfig)
	if _, err := stream.Conn.Write(append(line, '\n')); err != nil {
		return "", fmt.Errorf("sending the gatekeeper its config: %w", err)
	}

	// From here on the gatekeeper reports, and expects heartbeats.
	ready := make(chan sandbox.GateReady, 4)
	failed := make(chan string, 1)
	go o.followGatekeeper(podCtx, p, gk, ready, failed)
	beatNow := make(chan struct{}, 1)
	p.mu.Lock()
	p.beatNow = beatNow
	p.mu.Unlock()
	go func() {
		ticker := time.NewTicker(sandbox.HeartbeatInterval)
		defer ticker.Stop()
		for {
			beat, _ := json.Marshal(o.heartbeat(p, opts))
			if _, err := stream.Conn.Write(append(beat, '\n')); err != nil {
				return
			}
			select {
			case <-ticker.C:
			case <-beatNow:
			case <-podCtx.Done():
				return
			}
		}
	}()

	waitReady := func(timeout time.Duration, timeoutMsg string, want func(sandbox.GateReady) bool) (sandbox.GateReady, error) {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		for {
			select {
			case r := <-ready:
				if want(r) {
					return r, nil
				}
			case msg := <-failed:
				return sandbox.GateReady{}, errors.New("the gatekeeper failed: " + msg)
			case <-timer.C:
				return sandbox.GateReady{}, errors.New(timeoutMsg)
			case <-podCtx.Done():
				return sandbox.GateReady{}, podCtx.Err()
			case <-ctx.Done():
				return sandbox.GateReady{}, ctx.Err()
			}
		}
	}
	first, err := waitReady(readyTimeout, "the gatekeeper did not become ready", func(sandbox.GateReady) bool { return true })
	if err != nil {
		return "", err
	}
	if err := o.verifyGatekeeper(ctx, gk, first.RulesetHash, "lo"); err != nil {
		return "", err
	}

	// The TUN device, made by tun in the gatekeeper's namespace. What
	// tun writes on standard output is the Packet stream; that the
	// device is there it says on standard error.
	made := newFirstLineWriter(maxTunStderrLine)
	packets, err := openExecStream(ctx, o.docker, gk, "0", "", made, sandboximage.TunPath)
	if err != nil {
		return "", fmt.Errorf("starting tun: %w", err)
	}
	context.AfterFunc(podCtx, func() {
		packets.Close()
	})
	tunTimer := time.NewTimer(tunReady)
	defer tunTimer.Stop()
	select {
	case line, ok := <-made.line:
		if !ok {
			packets.Close()
			return "", errors.New("the sandbox's TUN device was not made: tun exited without reporting ready")
		}
		if line != sandbox.TUNReady {
			packets.Close()
			return "", fmt.Errorf("the sandbox's TUN device was not made: %s", line)
		}
	case <-tunTimer.C:
		packets.Close()
		return "", errors.New("the sandbox's TUN device was not made in time")
	case <-podCtx.Done():
		packets.Close()
		return "", podCtx.Err()
	case <-ctx.Done():
		packets.Close()
		return "", ctx.Err()
	}

	if p.isStopping() {
		packets.Close()
		return "", context.Canceled
	}

	// The Carrier, on the Mac, takes the stream from here on.
	carrierConfig := sandbox.CarrierConfig{
		Resolver:       resolver.String(),
		InterfaceExits: map[string][]string{},
	}
	for _, ifc := range cfg.AllowedInterfaces {
		carrierConfig.AllowedInterfaces = append(carrierConfig.AllowedInterfaces, ifc.Name)
		if len(ifc.ExpectedExitAddresses) > 0 {
			carrierConfig.InterfaceExits[ifc.Name] = append([]string(nil), ifc.ExpectedExitAddresses...)
		}
		if ifc.StandInAddresses {
			carrierConfig.StandInInterfaces = append(carrierConfig.StandInInterfaces, ifc.Name)
		}
	}
	if len(carrierConfig.InterfaceExits) == 0 {
		carrierConfig.InterfaceExits = nil
	}
	carrier, err := opts.Carry(carrierConfig, packets,
		func(report sandbox.CarrierReport) {
			p.mu.Lock()
			p.inUse = report
			p.mu.Unlock()
			// The gatekeeper is told at once.
			select {
			case beatNow <- struct{}{}:
			default:
			}
		},
		func(err error) { o.carrierEnded(p, err) })
	if err != nil {
		packets.Close()
		return "", fmt.Errorf("starting the sandbox's Carrier: %w", err)
	}
	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		carrier.Stop()
		packets.Close()
		return "", context.Canceled
	}
	p.carrier = carrier
	susp := p.suspended
	p.mu.Unlock()
	if susp {
		carrier.Lock()
		p.mu.Lock()
		stillSuspended := p.suspended
		p.mu.Unlock()
		if !stillSuspended {
			carrier.Unlock()
		}
	}

	if err := o.verifyGatekeeper(ctx, gk, first.RulesetHash, "lo", sandbox.TUNDevice); err != nil {
		return "", err
	}

	if gkConfig.TimezoneProbeURL != "" {
		r, err := waitReady(timezoneTimeout, "timed out waiting for the timezone probe", func(r sandbox.GateReady) bool { return r.Timezone != "" })
		if err != nil {
			return "", fmt.Errorf("reading the timezone of the exit address: %w", err)
		}
		if _, err := time.LoadLocation(r.Timezone); err != nil || r.Timezone == "Local" {
			return "", fmt.Errorf("the timezone probe answered %q, which is not an IANA timezone", r.Timezone)
		}
		timezone = r.Timezone
	}
	return timezone, nil
}

// ensureWorkstationImage builds a workstation's image, unless it is
// there, in the namespace of the sandbox it is built for: its steps
// have loopback and the sandbox's TUN device, and what they send goes
// to the sandbox's Carrier, by the Interface in use and under the
// lease, as what the workstation sends will. Docker runs build steps
// with its default capabilities (unlike the workstation itself, which
// runs with none), while their traffic is still refused while the gate
// is locked, so the gate is waited for first: a sandbox whose gate does
// not open builds no image, and one whose gate locks meanwhile loses
// the build, which the next start takes up again from the steps that
// were done.
//
// The image's base is another matter: Docker pulls it by itself, from
// the VM, by no Allowed Interface.
func (o *Orchestrator) ensureWorkstationImage(ctx, podCtx context.Context, p *pod, img sandboximage.Image) error {
	// A build ends with its sandbox: its steps would have no way out.
	building, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(podCtx, cancel)()
	gateOpened := false
	before := func() error {
		if err := awaitOpenGate(building, p, gateOpenTimeout); err != nil {
			return fmt.Errorf("the sandbox's image is built by way of its gate: %w", err)
		}
		gateOpened = true
		return nil
	}
	if err := o.ensureImage(building, img, before, namespaceOf(p.gatekeeper)); err != nil {
		if gateOpened {
			p.mu.Lock()
			gate := p.gate
			p.mu.Unlock()
			if !gate.Open {
				return fmt.Errorf("%w\nthe sandbox's gate, by way of which its image is built, is locked: %s", err, lockedFor(gate))
			}
		}
		return err
	}
	return nil
}

// awaitOpenGate waits until a sandbox's gatekeeper says its gate is
// open, for as long as timeout, and says why it is locked when it does
// not open.
func awaitOpenGate(ctx context.Context, p *pod, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		p.mu.Lock()
		gate, said := p.gate, p.gateSaid
		p.mu.Unlock()
		if gate.Open {
			return nil
		}
		select {
		case <-said:
		case <-p.gone:
			return errors.New("the gatekeeper stopped")
		case <-deadline.C:
			return fmt.Errorf("the gate did not open: %s", lockedFor(gate))
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// lockedFor is why a gate is locked, in the words of its lock reason,
// with the address the probe saw where that is the reason.
func lockedFor(gate sandbox.GateTelemetry) string {
	switch {
	case gate.LockReason == "":
		return "the gatekeeper has not said why"
	case gate.LockReason == sandbox.LockExitAddressMismatch && gate.ExitAddress != "":
		return string(gate.LockReason) + ", seen at " + gate.ExitAddress
	}
	return string(gate.LockReason)
}

// carrierEnded is told that a sandbox's Carrier is gone by itself. The
// sandbox's Packet stream went with it, and so did its device: nothing
// of the sandbox can leave, and nothing is gained by keeping it.
func (o *Orchestrator) carrierEnded(p *pod, err error) {
	if !p.claimStop() {
		return
	}
	why := "the sandbox's Carrier stopped"
	if err != nil {
		why += ": " + err.Error()
	}
	// A Carrier ends when its Packet stream does, which is what the end
	// of the gatekeeper looks like from the Mac: that is then what
	// happened. Only report the gatekeeper stopped when inspection
	// confirms it is absent or not running (not on a daemon error).
	p.mu.Lock()
	gk := p.gatekeeper
	p.mu.Unlock()
	if gk != "" {
		inspectCtx, cancel := context.WithTimeout(context.Background(), dockerCallTimeout)
		inspected, inspectErr := o.docker.ContainerInspect(inspectCtx, gk, client.ContainerInspectOptions{})
		cancel()
		if cerrdefs.IsNotFound(inspectErr) || (inspectErr == nil && (inspected.Container.State == nil || !inspected.Container.State.Running)) {
			why = "the gatekeeper stopped"
		}
	}
	if teardownErr := o.teardown(context.Background(), p); teardownErr != nil {
		why += "; " + teardownErr.Error()
	}
	o.setTerminalStatus(p, sandbox.Status{State: sandbox.StateError, Error: why})
}

// verifyGatekeeper asks, in the gatekeeper's namespace and now, whether
// its ruleset is live and intact, and whether the namespace holds the
// devices it should and no other.
func (o *Orchestrator) verifyGatekeeper(ctx context.Context, containerID, rulesetHash string, devices ...string) error {
	raw := make([]byte, 8)
	rand.Read(raw)
	nonce := hex.EncodeToString(raw)
	out, _, err := o.exec(ctx, containerID, "0", nil, sandboximage.GatekeeperPath, "verify", nonce)
	if err != nil {
		return fmt.Errorf("verifying the gate: %w", err)
	}
	var verdict struct {
		Nonce       string   `json:"nonce"`
		OK          bool     `json:"ok"`
		RulesetHash string   `json:"rulesetHash"`
		Devices     []string `json:"devices"`
		Problems    []string `json:"problems"`
	}
	if err := json.Unmarshal([]byte(out), &verdict); err != nil || verdict.Nonce != nonce {
		return fmt.Errorf("verifying the gate: unexpected answer %q", strings.TrimSpace(out))
	}
	if !verdict.OK || verdict.RulesetHash != rulesetHash {
		return fmt.Errorf("the gate is not in place: %s", strings.Join(verdict.Problems, "; "))
	}
	sort.Strings(verdict.Devices)
	sort.Strings(devices)
	if !slices.Equal(verdict.Devices, devices) {
		return fmt.Errorf("the sandbox's namespace holds the devices %v, and should hold %v", verdict.Devices, devices)
	}
	return nil
}

// followGatekeeper turns the gatekeeper's reports into Updates until the
// gatekeeper stops, which ends the sandbox.
func (o *Orchestrator) followGatekeeper(ctx context.Context, p *pod, gatekeeperID string, ready chan<- sandbox.GateReady, failed chan<- string) {
	tailErr := o.tail(ctx, gatekeeperID, func(line []byte) {
		var r sandbox.GateReport
		if json.Unmarshal(line, &r) != nil {
			return
		}
		switch {
		case r.Ready != nil:
			select {
			case ready <- *r.Ready:
			default:
			}
		case r.Gate != nil:
			// What the gatekeeper says of the gate, and which Interface
			// in use it has taken note of, is the Carrier's to know.
			p.mu.Lock()
			if p.stopping {
				p.mu.Unlock()
				return
			}
			carrier := p.carrier
			said := p.gateSaid
			wsReady := p.workstationReady
			p.gate, p.gateReceived, p.gateSaid = *r.Gate, true, make(chan struct{})
			p.mu.Unlock()
			close(said)
			if carrier != nil {
				j := sandbox.CarrierJudgement{
					Open:                  r.Gate.Open,
					LeaseFor:              r.Gate.LeaseFor,
					Held:                  r.Gate.Held,
					Interface:             r.Gate.Interface,
					InterfaceChange:       r.Gate.InterfaceChange,
					Locks:                 r.Gate.Locks,
					ExitAddress:           r.Gate.ExitAddress,
					PhysicalExitAddresses: r.Gate.PhysicalExitAddresses,
				}
				if o.suspended.Load() {
					j = sandbox.CarrierJudgement{Open: false, Held: false, Locks: r.Gate.Locks}
				}
				carrier.Judge(j)
			}
			if p.isStopping() {
				return
			}
			o.notify(sandbox.Update{SandboxID: p.cfg.ID, Gate: r.Gate})
			if wsReady {
				o.setStatus(p, gateStatus(*r.Gate))
			}
		case r.Error != "":
			select {
			case failed <- r.Error:
			default:
			}
		}
	})
	close(p.gone)
	if ctx.Err() != nil {
		return
	}
	failMsg := "it stopped"
	if tailErr != nil {
		failMsg += ": " + tailErr.Error()
	}
	select {
	case failed <- failMsg:
	default:
	}
	// The gatekeeper is gone (taking the TUN device with it, even though
	// the namespace lives while the workstation is still in it): the
	// workstation has no way out, and nothing is gained by keeping it.
	p.mu.Lock()
	wsReady := p.workstationReady
	if !wsReady || p.stopping {
		p.mu.Unlock()
		return
	}
	p.stopping = true
	p.mu.Unlock()
	why := "the gatekeeper stopped"
	if tailErr != nil {
		why += ": " + tailErr.Error()
	}
	if teardownErr := o.teardown(context.Background(), p); teardownErr != nil {
		why += "; " + teardownErr.Error()
	}
	o.setTerminalStatus(p, sandbox.Status{State: sandbox.StateError, Error: why})
}

// gateStatus is the sandbox's status as its gate's telemetry tells it.
func gateStatus(t sandbox.GateTelemetry) sandbox.Status {
	if t.Open {
		return sandbox.Status{State: sandbox.StateGateOpen, ExitAddress: t.ExitAddress}
	}
	s := sandbox.Status{State: sandbox.StateGateLocked, LockReason: t.LockReason}
	if t.LockReason == sandbox.LockExitAddressMismatch {
		s.ExitAddress = t.ExitAddress
	}
	return s
}

// workstationMounts are what a workstation mounts beyond its image and
// its memory: the sandbox's Home, which Docker makes, with the sandbox's
// label, where it is not there; its /tmp; the packs' volumes, which it
// only reads; and the Shared Folder the sandbox is given, where it is
// given one.
//
// /tmp is a volume with no name, on the VM's disk: Docker makes one
// with each workstation, empty and with the owner and the mode of the
// image's /tmp, and removes it with that workstation. Programs run from
// it, as they do from the Home.
func workstationMounts(sandboxID string, packs []pack.Manifest, sharedFolder string) []mount.Mount {
	label := func() *mount.VolumeOptions {
		return &mount.VolumeOptions{Labels: map[string]string{labelSandbox: sandboxID}}
	}
	mounts := []mount.Mount{
		{Type: mount.TypeVolume, Source: HomeVolume(sandboxID), Target: sandbox.HomePath, VolumeOptions: label()},
		{Type: mount.TypeVolume, Target: sandbox.TmpPath, VolumeOptions: label()},
	}
	for _, m := range packs {
		for _, v := range m.RuntimeLayer.Volumes {
			mounts = append(mounts, mount.Mount{Type: mount.TypeVolume, Source: v.Name, Target: v.Path, ReadOnly: true})
		}
	}
	if sharedFolder != "" {
		// A bind, not a volume: Docker refuses it where the folder is not
		// there, which is where the VM does not mount the Mac's.
		mounts = append(mounts, mount.Mount{Type: mount.TypeBind, Source: sharedFolder, Target: sandbox.SharedFolderPath})
	}
	return mounts
}

// serveLink opens the sandbox's Link and has it served. The Link is the
// standard streams of the supervisor's link, run in the workstation as
// the agent's user: it is carried by the Docker API, as the Packet
// stream is, so nothing listens for it on the Mac and no port of the
// sandbox is published. It ends with the sandbox; teardown waits until
// serve returns so any Host Tools finish shutting down before Stop
// completes.
func (o *Orchestrator) serveLink(ctx, podCtx context.Context, p *pod, serve func(io.ReadWriteCloser)) error {
	p.mu.Lock()
	ws := p.workstation
	p.mu.Unlock()
	stream, err := openExecStream(ctx, o.docker, ws, sandboximage.WorkstationUser, "", io.Discard, sandboximage.SupervisorPath, "link")
	if err != nil {
		return fmt.Errorf("opening the sandbox's Link: %w", err)
	}
	done := make(chan struct{})
	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		stream.Close()
		return context.Canceled
	}
	p.linkDone = done
	p.mu.Unlock()
	stopClose := context.AfterFunc(podCtx, func() {
		stream.Close()
	})
	go func() {
		defer close(done)
		defer stopClose()
		defer stream.Close()
		serve(endsWithItsSandbox{stream, podCtx.Done()})
	}()
	return nil
}

// endsWithItsSandbox is a stream that the end of its sandbox closes:
// whoever reads it is then told that it ended, as a stream does, and
// not that it broke.
type endsWithItsSandbox struct {
	io.ReadWriteCloser
	ended <-chan struct{}
}

func (s endsWithItsSandbox) Read(p []byte) (int, error) {
	n, err := s.ReadWriteCloser.Read(p)
	if err != nil {
		select {
		case <-s.ended:
			err = io.EOF
		default:
		}
	}
	return n, err
}

// startWorkstation creates and starts the container the agent works in.
func (o *Orchestrator) startWorkstation(ctx, podCtx context.Context, p *pod, image, timezone string, packs []pack.Manifest) error {
	cfg, sharedFolder := p.cfg, p.sharedFolder
	// That the workstation mounts a Shared Folder is the supervisor's to
	// know: where it mounts none, an empty folder one left in the Home
	// goes.
	supervisor := sandbox.SupervisorConfig{SharedFolder: sharedFolder != ""}
	if cfg.HostTools.Enabled {
		// The supervisor registers the server by which the agent runs
		// Host Tools, and tells the agent what their Wall was given.
		supervisor.HostTools = &sandbox.HostToolsNotice{GPU: cfg.HostTools.GPU, MacName: cfg.HostTools.MacName, Applications: cfg.HostTools.Applications}
	}
	env := []string{"TZ=" + timezone}
	// Where an agent that is sent to a registry of the app's own finds it.
	registries := sandbox.RegistryEnvironment()
	for _, name := range slices.Sorted(maps.Keys(registries)) {
		env = append(env, name+"="+registries[name])
	}
	for _, m := range packs {
		for k, v := range m.RuntimeLayer.Env {
			env = append(env, k+"="+v)
		}
		if d := m.DaemonProcess; d != nil {
			supervisor.Daemons = append(supervisor.Daemons, sandbox.Daemon{Pack: m.Name, Command: d.Command, ReadinessPort: d.ReadinessPort})
		}
		if b := m.MCPBridge; b != nil {
			supervisor.MCPServers = append(supervisor.MCPServers, sandbox.MCPServer{Name: b.Name, Command: b.Command, Env: b.Env})
		}
	}
	supervisorJSON, _ := json.Marshal(supervisor)
	env = append(env, sandbox.SupervisorConfigEnv+"="+string(supervisorJSON))

	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		return context.Canceled
	}
	p.wsCreating = true
	gk := p.gatekeeper
	p.mu.Unlock()
	created, err := o.docker.ContainerCreate(ctx, client.ContainerCreateOptions{
		Name: WorkstationContainer(cfg.ID),
		Config: &container.Config{
			Image:  image,
			User:   sandboximage.WorkstationUser,
			Env:    env,
			Labels: workstationLabels(cfg, o.instanceName()),
		},
		HostConfig: WorkstationHostConfig(cfg, gk, packs, sharedFolder),
	})
	if err != nil {
		if sharedFolder != "" && strings.Contains(err.Error(), sharedFolder) {
			return fmt.Errorf("the VM does not see the sandbox's Shared Folder: start the Colima profile with --mount %s:w (%w)", filepath.Dir(sharedFolder), err)
		}
		return fmt.Errorf("creating the workstation: %w", err)
	}
	ws := created.ID
	p.mu.Lock()
	p.workstation = ws
	stopping := p.stopping
	p.mu.Unlock()
	if stopping {
		return context.Canceled
	}

	if _, err := o.docker.ContainerStart(ctx, ws, client.ContainerStartOptions{}); err != nil {
		return fmt.Errorf("starting the workstation: %w", err)
	}
	p.mu.Lock()
	if p.stopping {
		p.mu.Unlock()
		return context.Canceled
	}
	p.workstationReady = true
	gate, haveGate := p.gate, p.gateReceived
	p.mu.Unlock()
	if haveGate {
		o.setStatus(p, gateStatus(gate))
	}

	go o.followWorkstation(podCtx, p, ws)
	return nil
}

// followWorkstation reads, validates and forwards the workstation's
// reports until the workstation stops. If the workstation stops
// unexpectedly while the pod is not stopping, the pod is torn down and
// enters StateError.
func (o *Orchestrator) followWorkstation(ctx context.Context, p *pod, workstationID string) {
	tailErr := o.tail(ctx, workstationID, func(line []byte) {
		if p.isStopping() {
			return
		}
		var r sandbox.SupervisorReport
		if json.Unmarshal(line, &r) != nil {
			return
		}
		switch {
		case r.Status != nil:
			clean := o.sanitizeWorkstationStatus(p, *r.Status)
			if !p.isStopping() {
				o.notify(sandbox.Update{SandboxID: p.cfg.ID, Workstation: &clean})
			}
		case r.MCPCall != nil:
			clean := sanitizeMCPCall(p, *r.MCPCall)
			if clean != nil && !p.isStopping() {
				o.notify(sandbox.Update{SandboxID: p.cfg.ID, MCPCall: clean})
			}
		}
	})
	if ctx.Err() != nil {
		return
	}
	if !p.claimStop() {
		return
	}
	why := "the workstation stopped"
	if tailErr != nil {
		why += ": " + tailErr.Error()
	}
	if teardownErr := o.teardown(context.Background(), p); teardownErr != nil {
		why += "; " + teardownErr.Error()
	}
	o.setTerminalStatus(p, sandbox.Status{State: sandbox.StateError, Error: why})
}

// sanitizeWorkstationStatus validates and bounds an untrusted report from
// a workstation so every word the Card displays is the app's own.
func (o *Orchestrator) sanitizeWorkstationStatus(p *pod, raw sandbox.WorkstationStatus) sandbox.WorkstationStatus {
	var clean sandbox.WorkstationStatus
	if t, err := time.Parse(time.RFC3339, raw.Clock); err == nil {
		clean.Clock = t.Format(time.RFC3339)
	}
	if len(raw.Daemons) > 0 && len(p.daemonPacks) > 0 {
		seen := make(map[string]bool, len(p.daemonPacks))
		for _, d := range raw.Daemons {
			if !p.daemonPacks[d.Pack] || seen[d.Pack] {
				continue
			}
			seen[d.Pack] = true
			clean.Daemons = append(clean.Daemons, sandbox.DaemonState{
				Pack:  strings.Clone(d.Pack),
				Ready: d.Ready,
				Error: sanitizeDaemonError(d.Ready, d.Error),
			})
		}
	}
	if len(raw.Sessions) > 0 {
		seen := map[string]bool{}
		for _, s := range raw.Sessions {
			if len(clean.Sessions) >= maxReportedSessions {
				break
			}
			if seen[s.ID] || !o.HasSession(p.cfg.ID, s.ID) {
				continue
			}
			seen[s.ID] = true
			agent := ""
			if known, ok := sandbox.KnownAgent(s.Agent); ok {
				agent = known.Executable
			}
			clean.Sessions = append(clean.Sessions, sandbox.SessionState{
				ID:    strings.Clone(s.ID),
				Agent: agent,
			})
		}
	}
	if raw.MemoryLimit > 0 {
		maxLimit := maxFallbackMemLimit
		if p.cfg.Resources.MemoryMB > 0 {
			maxLimit = uint64(p.cfg.Resources.MemoryMB) << 20
		}
		limit := raw.MemoryLimit
		if limit > maxLimit {
			limit = maxLimit
		}
		used := raw.MemoryUsed
		if used > limit {
			used = limit
		}
		clean.MemoryUsed = used
		clean.MemoryLimit = limit
	}
	return clean
}

// sanitizeDaemonError maps an untrusted daemon error string strictly to
// fixed app-owned phrases.
func sanitizeDaemonError(ready bool, raw string) string {
	if ready {
		return ""
	}
	switch {
	case raw == "":
		return ""
	case raw == "it did not start":
		return "it did not start"
	case raw == "it exited" || strings.HasPrefix(raw, "it exited:"):
		return "it exited"
	case raw == "not accepting connections yet":
		return "not accepting connections yet"
	default:
		return "not ready"
	}
}

// sanitizeMCPCall validates and bounds an untrusted MCPCall report,
// dropping calls whose server is not one of the sandbox's own servers.
func sanitizeMCPCall(p *pod, raw sandbox.MCPCall) *sandbox.MCPCall {
	if !p.mcpServers[raw.Server] {
		return nil
	}
	return &sandbox.MCPCall{
		Time:      raw.Time,
		Server:    strings.Clone(raw.Server),
		FromAgent: raw.FromAgent,
		Method:    sanitizeLineText(raw.Method, maxMCPMethodRunes),
		Summary:   sanitizeLineText(raw.Summary, maxMCPSummaryRunes),
	}
}

// sanitizeLineText replaces whitespace control characters with spaces,
// drops other control characters, and bounds the result to maxRunes.
func sanitizeLineText(s string, maxRunes int) string {
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		} else if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			continue
		}
		if count >= maxRunes {
			b.WriteRune('…')
			break
		}
		b.WriteRune(r)
		count++
	}
	return b.String()
}
