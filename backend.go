package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	"github.com/egoist/mygo"

	"zeolite/internal/carrier"
	"zeolite/internal/configstore"
	"zeolite/internal/dashboard"
	"zeolite/internal/hosttool"
	"zeolite/internal/hostwatch"
	"zeolite/internal/link"
	"zeolite/internal/orchestrator"
	"zeolite/internal/sandbox"
	"zeolite/internal/sharedfolder"
	"zeolite/internal/viewport"
)

// vmOrchestrator is the subset of *orchestrator.Orchestrator that
// backend calls. Production uses *orchestrator.Orchestrator; tests may
// substitute a fake without talking to Docker.
type vmOrchestrator interface {
	RemoveOrphans(ctx context.Context) error
	LoadBackstop(ctx context.Context) error
	ExposedMacFolders(ctx context.Context, root orchestrator.SharedFolderRoot) ([]string, bool, error)
	SetSuspended(suspended bool)
	BeatNow()
	Start(ctx context.Context, cfg sandbox.Config, opts orchestrator.StartOptions) error
	Stop(ctx context.Context, sandboxID string) error
	HasSession(sandboxID, sessionID string) bool
	SharedFolderMounted(path string) bool
	SharedFolderOf(sandboxID string) string
	RemoveHome(ctx context.Context, sandboxID string) error
	Close(ctx context.Context)
	OpenTerminalSession(ctx context.Context, sandboxID, fromSessionID string) (*orchestrator.TerminalSession, error)
	PasteImage(ctx context.Context, sandboxID, ext string, data []byte) (string, error)
	DialWorkstation(ctx context.Context, sandboxID string, port int) (io.ReadWriteCloser, error)
}

type inflightStart struct {
	cancel context.CancelFunc
}

// backend is what the dashboard runs on: the orchestrator on the Colima
// profile, the config file, the Host Watchdog and the Shared Folders on
// this Mac's disk.
type backend struct {
	store    *configstore.Store
	watchdog *hostwatch.Watchdog
	folders  *sharedfolder.Folders
	// instance identifies this app instance from its canonical data
	// directory, ready to scope its containers and Backstop helper.
	instance string
	// carrier is the Carrier's program on this Mac's disk, which is
	// started for each sandbox that has a network. noCarrier is why
	// there is none: no such sandbox starts without it.
	carrier   *carrier.Program
	noCarrier error
	// hostTools starts the Host Tools of the sandboxes that are given
	// some, each under the Host Tool Wall. noHostTools is why it cannot:
	// no such sandbox starts without it.
	hostTools   *hosttool.Tools
	noHostTools error
	// tell passes an Update on to the dashboard, from any goroutine.
	tell func(sandbox.Update)
	// openVM connects to the VM's Docker daemon. Defaults to
	// orchestrator.NewForInstance on orchestrator.ColimaEndpoint().
	openVM func(context.Context) (vmOrchestrator, error)
	// forgetWatchdog clears cached Host Watchdog readings on wake.
	// Defaults to b.watchdog.Forget.
	forgetWatchdog func()
	// onRuntimeChange notifies the window when the VM banner or mount
	// status changes so the view redraws.
	onRuntimeChange func()

	// connectSem serializes VM connection and Backstop reloads without
	// holding mu across Docker calls, while respecting context
	// cancellation.
	connectSem chan struct{}

	mu             sync.Mutex
	orch           vmOrchestrator
	vmReady        bool
	connectDone    chan struct{}
	orphansPending bool
	suspended      bool
	runtime        dashboard.Runtime
	// noSharedFolder is why no sandbox can be started with a Shared
	// Folder, or empty: the VM does not mount the root that holds them,
	// or has not been asked yet.
	noSharedFolder string
	// starting tracks cancel functions for in-flight Start calls by
	// sandbox ID so Stop can cancel a build or start immediately.
	starting map[string]map[*inflightStart]struct{}

	// folderMu makes seeing that no sandbox mounts a Shared Folder, and
	// claiming it for deletion, one step, which no start that is about
	// to mount it comes between. mounting counts, by a folder's name,
	// the starts under way that mount it, and removing marks folders
	// whose deletion is under way so folderMu is released across the
	// disk walk.
	folderMu sync.Mutex
	mounting map[string]int
	removing map[string]bool
}

// logName removes control characters (including newlines and escape
// sequences) from a sandbox's name before it reaches a log line.
func logName(name string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, name)
}

// howToStartColima is the command that starts the VM as the app expects
// it: 4 CPUs and 8 GiB of memory (room for sandboxes, which default to
// 2 CPUs and 4 GiB), mounting the Shared Folders' root and nothing else
// of this Mac. The README gives the same command.
func (b *backend) howToStartColima() string {
	return "colima start --profile zeolite --cpu 4 --memory 8 --disk 40 --vm-type vz --activate=false --mount " + b.folders.Root() + ":w"
}

func newBackend(dir, sharedFolderRoot, hostToolRoot, instance string, tell func(sandbox.Update)) *backend {
	folders := sharedfolder.New(sharedFolderRoot)
	hostTools, noHostTools := hosttool.Install(hostToolRoot)
	program, noCarrier := carrier.Install(dir)
	b := &backend{
		carrier:        program,
		noCarrier:      noCarrier,
		hostTools:      hostTools,
		noHostTools:    noHostTools,
		store:          configstore.Open(dir),
		watchdog:       hostwatch.New(),
		folders:        folders,
		instance:       instance,
		tell:           tell,
		connectSem:     make(chan struct{}, 1),
		runtime:        dashboard.Runtime{SharedFolderRoot: sharedFolderRoot},
		noSharedFolder: "Checking VM mount setup. Try again in a moment.",
		starting:       map[string]map[*inflightStart]struct{}{},
		mounting:       map[string]int{},
		removing:       map[string]bool{},
	}
	b.openVM = func(ctx context.Context) (vmOrchestrator, error) {
		return orchestrator.NewForInstance(ctx, orchestrator.ColimaEndpoint(), b.instance, b.tell)
	}
	b.forgetWatchdog = b.watchdog.Forget
	// A physical exit address that was not known before goes to the
	// gatekeepers at once, not at the next heartbeat.
	b.watchdog.OnPhysicalExitChange(b.beatNow)
	return b
}

func (b *backend) notifyRuntimeChange() {
	if b.onRuntimeChange != nil {
		b.onRuntimeChange()
	}
}

// beginConnect marks an asynchronous startup connect as in flight before
// its goroutine is scheduled so RemoveSharedFolder waits for orphan
// cleanup to settle instead of racing ahead of it.
func (b *backend) beginConnect() {
	b.mu.Lock()
	if b.connectDone == nil {
		b.connectDone = make(chan struct{})
	}
	b.mu.Unlock()
}

// connect reaches the VM's Docker daemon, removes what an earlier run
// left there, loads the Backstop, and checks what the VM mounts of this
// Mac: the Shared Folders' root, or nothing. It is slow the first time,
// when the gatekeeper's image is built.
func (b *backend) connect(ctx context.Context) {
	b.mu.Lock()
	done := b.connectDone
	b.mu.Unlock()
	defer func() {
		if done != nil {
			b.mu.Lock()
			if b.connectDone == done {
				b.connectDone = nil
			}
			b.mu.Unlock()
			close(done)
		}
	}()
	_, _ = b.prepareVM(ctx, false)
}

func (b *backend) prepareVM(ctx context.Context, forceReload bool) (vmOrchestrator, error) {
	select {
	case b.connectSem <- struct{}{}:
		defer func() { <-b.connectSem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	b.mu.Lock()
	orch := b.orch
	ready := b.vmReady
	orphansPending := b.orphansPending
	b.mu.Unlock()
	if !forceReload && orch != nil && ready && !orphansPending {
		return orch, nil
	}

	if orch == nil {
		opened, err := b.openVM(ctx)
		if err != nil {
			b.mu.Lock()
			b.runtime.Problem = "Colima profile “zeolite” is not responding. Start it with: " + b.howToStartColima()
			b.noSharedFolder = "The VM is not available."
			b.vmReady = false
			b.mu.Unlock()
			b.notifyRuntimeChange()
			return nil, errors.New("the VM is not available")
		}
		orch = opened
		orphansPending = true
		b.mu.Lock()
		b.orch = orch
		b.orphansPending = true
		if b.suspended {
			orch.SetSuspended(true)
		}
		b.mu.Unlock()
	}

	// A root that could not be prepared has no marker, and no mount is
	// taken for it.
	marker, prepareErr := b.folders.Prepare()
	root := orchestrator.SharedFolderRoot{
		Path:          b.folders.Root(),
		MarkerName:    sharedfolder.MarkerName,
		MarkerToken:   marker,
		OtherRootPath: sharedfolder.DefaultRoot,
	}
	var orphans error
	if orphansPending {
		orphans = orch.RemoveOrphans(ctx)
		if orphans == nil {
			b.mu.Lock()
			b.orphansPending = false
			b.mu.Unlock()
		}
	}
	// The Backstop is loaded whether or not an orphan stayed.
	backstop := orch.LoadBackstop(ctx)

	problem := ""
	noSharedFolder := ""
	vmReady := false
	switch {
	case orphans != nil:
		problem = "Removing what an earlier run left behind failed: " + orphans.Error()
		noSharedFolder = "Could not check the VM's Shared Folders mount."
	case backstop != nil:
		problem = "Loading the Backstop failed: " + strings.TrimPrefix(backstop.Error(), "loading the backstop: ")
		noSharedFolder = "Could not check the VM's Shared Folders mount."
	default:
		if exposed, mounted, err := orch.ExposedMacFolders(ctx, root); err != nil {
			problem = "Could not check what the VM sees of this Mac's files: " + err.Error()
			noSharedFolder = "Could not check the VM's Shared Folders mount."
		} else {
			if len(exposed) > 0 {
				problem = "The VM that runs sandboxes mounts " + strings.Join(exposed, ", ") + " of this Mac: anything that escaped a sandbox could read it. Recreate the Colima profile: " + b.howToStartColima()
			} else {
				vmReady = true
			}
			switch {
			case prepareErr != nil:
				noSharedFolder = "Could not prepare Shared Folders root: " + prepareErr.Error()
			case !mounted:
				noSharedFolder = "The VM does not mount the Shared Folders' root, " + b.folders.Root() + ". Recreate the Colima profile: " + b.howToStartColima()
			default:
				noSharedFolder = ""
			}
		}
	}

	b.mu.Lock()
	b.runtime.Problem = problem
	b.noSharedFolder = noSharedFolder
	b.vmReady = vmReady
	b.mu.Unlock()
	b.notifyRuntimeChange()
	return orch, nil
}

func (b *backend) ensureVM(ctx context.Context, needSharedFolder bool) (vmOrchestrator, error) {
	b.mu.Lock()
	orch, ready, noShared := b.orch, b.vmReady, b.noSharedFolder
	b.mu.Unlock()
	if orch != nil && ready && (!needSharedFolder || noShared == "") {
		return orch, nil
	}
	orch, err := b.prepareVM(ctx, orch != nil)
	if err != nil {
		return nil, err
	}
	b.mu.Lock()
	ready, problem := b.vmReady, b.runtime.Problem
	b.mu.Unlock()
	if !ready {
		if problem != "" {
			return nil, errors.New(problem)
		}
		return nil, errors.New("the VM is not ready")
	}
	return orch, nil
}

func (b *backend) ensureOrchestrator(ctx context.Context) (vmOrchestrator, error) {
	b.mu.Lock()
	orch := b.orch
	b.mu.Unlock()
	if orch != nil {
		return orch, nil
	}
	return b.prepareVM(ctx, false)
}

func (b *backend) currentOrchestrator() vmOrchestrator {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.orch
}

func (b *backend) orchestrator() (vmOrchestrator, error) {
	if orch := b.currentOrchestrator(); orch != nil {
		return orch, nil
	}
	return nil, errors.New("the VM is not available")
}

func isBackstopUnavailable(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "the backstop is not loaded") || strings.Contains(msg, "the backstop is not in place")
}

// setSuspended tells the gates that the Mac is going to sleep, or woke.
// When it woke, the Host Watchdog first forgets what it read of this
// Mac, whether or not the VM answers: it may have woken on another
// network. The heartbeats that resume then say that this Mac's physical
// exit addresses are not known, until they are read again.
func (b *backend) setSuspended(suspended bool) {
	if suspended {
		log.Print("this Mac is going to sleep: every gate is locked until it wakes")
	} else {
		b.forgetWatchdog()
		log.Print("this Mac woke: the Host Watchdog has forgotten what it read of it, and reads again")
	}
	b.mu.Lock()
	b.suspended = suspended
	orch := b.orch
	b.mu.Unlock()
	if orch != nil {
		orch.SetSuspended(suspended)
	}
}

// beatNow has every running sandbox's gatekeeper told at once what the
// Host Watchdog has just read.
func (b *backend) beatNow() {
	if orch, err := b.orchestrator(); err == nil {
		orch.BeatNow()
	}
}

// Interfaces lists the interfaces of this Mac a sandbox could leave by
// now, each with what the system calls its port.
func (b *backend) Interfaces() []dashboard.Interface {
	var out []dashboard.Interface
	for _, ifc := range hostwatch.Interfaces() {
		out = append(out, dashboard.Interface{Name: ifc.Name, Title: ifc.Title})
	}
	return out
}

// carry starts a sandbox's Carrier on its Packet stream, under the
// Carrier Wall. It runs nothing of the agent's. What the agent asks to
// run on this Mac is a Host Tool, under the Host Tool Wall: those two
// are what the app starts on this Mac for a sandbox.
func (b *backend) carry(name string) func(sandbox.CarrierConfig, io.ReadWriteCloser, func(sandbox.CarrierReport), func(error)) (orchestrator.Carrier, error) {
	safeName := logName(name)
	return func(cfg sandbox.CarrierConfig, stream io.ReadWriteCloser, report func(sandbox.CarrierReport), ended func(error)) (orchestrator.Carrier, error) {
		if b.noCarrier != nil {
			return nil, b.noCarrier
		}
		c, err := b.carrier.Start(cfg, stream, carrier.Events{
			Report: report,
			Said:   func(line string) { log.Printf("%s: %s", safeName, line) },
			Ended:  ended,
		})
		if err != nil {
			return nil, err
		}
		return c, nil
	}
}

func (b *backend) Validate(cfg sandbox.Config) []sandbox.FieldError {
	return cfg.Validate()
}

func (b *backend) Save(configs []sandbox.Config) error { return b.store.Save(configs) }

func (b *backend) Runtime() dashboard.Runtime {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.runtime
}

func (b *backend) Start(cfg sandbox.Config) error {
	// The first start builds the workstation image. Register the cancel
	// function before connecting or building so Stop can cancel a hung
	// start immediately.
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	entry := &inflightStart{cancel: cancel}
	b.mu.Lock()
	if b.starting[cfg.ID] == nil {
		b.starting[cfg.ID] = map[*inflightStart]struct{}{}
	}
	b.starting[cfg.ID][entry] = struct{}{}
	b.mu.Unlock()
	defer func() {
		cancel()
		b.mu.Lock()
		delete(b.starting[cfg.ID], entry)
		if len(b.starting[cfg.ID]) == 0 {
			delete(b.starting, cfg.ID)
		}
		b.mu.Unlock()
	}()

	if cfg.HostTools.Enabled {
		if cfg.SharedFolder == "" {
			return errors.New("a sandbox with Host Tools requires a Shared Folder")
		}
		if b.noHostTools != nil {
			return fmt.Errorf("the sandbox is given Host Tools, which cannot be run: %w", b.noHostTools)
		}
		// Said here, where the sandbox's user reads it: its Host
		// Tools would be refused for it later, and say nothing.
		if err := b.hostTools.CheckApplications(cfg.HostTools.Applications); err != nil {
			return fmt.Errorf("the sandbox's Host Tools: %w", err)
		}
	}

	orch, err := b.ensureVM(ctx, cfg.SharedFolder != "")
	if err != nil {
		return err
	}
	conditions, gate := cfg.HostConditions, cfg.Gate
	opts := orchestrator.StartOptions{
		ConditionsMet: func() bool { return b.watchdog.Met(conditions) },
		// This Mac's physical exit addresses, as the sandbox's own probe URLs
		// see them: asked only while its Interface in use expects those,
		// or any exit address but those.
		PhysicalExits: func(beside string) ([]string, bool) { return b.watchdog.PhysicalExitAddresses(beside, gate) },
		Carry:         b.carry(cfg.Name),
	}
	if name := cfg.SharedFolder; name != "" {
		b.mu.Lock()
		why := b.noSharedFolder
		b.mu.Unlock()
		if why != "" {
			return errors.New(why)
		}
		b.folderMu.Lock()
		if b.removing[name] {
			b.folderMu.Unlock()
			return errors.New("the Shared Folder is being deleted: try again once deletion finishes")
		}
		err := b.folders.Create(name)
		if err == nil {
			b.mounting[name]++
		}
		b.folderMu.Unlock()
		if err != nil {
			return err
		}
		// By the time the start returns, the orchestrator says whether
		// the sandbox mounts the folder.
		defer func() {
			b.folderMu.Lock()
			b.mounting[name]--
			b.folderMu.Unlock()
		}()
		opts.SharedFolder = b.folders.Path(name)
	}
	opts.Link = b.link(cfg, opts.SharedFolder)
	err = orch.Start(ctx, cfg, opts)
	if err != nil && ctx.Err() == nil && isBackstopUnavailable(err) {
		// The VM may have restarted while the app stayed open: reload
		// the Backstop and recheck VM mounts, then try once more. A
		// Backstop tampered with in the VM does not match here.
		reloaded, reloadErr := b.prepareVM(ctx, true)
		if reloadErr != nil {
			return reloadErr
		}
		b.mu.Lock()
		ready, problem, noShared := b.vmReady, b.runtime.Problem, b.noSharedFolder
		b.mu.Unlock()
		if !ready {
			if problem != "" {
				return errors.New(problem)
			}
			return err
		}
		if cfg.SharedFolder != "" && noShared != "" {
			return errors.New(noShared)
		}
		err = reloaded.Start(ctx, cfg, opts)
	}
	return err
}

// link serves a sandbox's Link: what its workstation asks of the app.
// An agent's raised hand is told to the dashboard. A sandbox that is
// given Host Tools has them run, each under the Host
// Tool Wall, for as long as the Link is open; one that is given none is
// refused. The app reads none of what a Host Tool printed: it passes it
// on.
func (b *backend) link(cfg sandbox.Config, sharedFolder string) func(io.ReadWriteCloser) {
	safeName := logName(cfg.Name)
	return func(stream io.ReadWriteCloser) {
		handlers := link.Handlers{Hand: func(r sandbox.HandRequest) string { return b.raiseHand(cfg.ID, r.Session) }}
		if cfg.HostTools.Enabled {
			var served *hosttool.Served
			var err error
			switch {
			case b.noHostTools != nil:
				err = b.noHostTools
			case b.hostTools == nil:
				err = errors.New("the sandbox's Host Tools are not available")
			case sharedFolder == "":
				err = errors.New("a sandbox with Host Tools requires a Shared Folder")
			default:
				settings := hosttool.Settings{SandboxID: cfg.ID, SharedFolder: sharedFolder, GPU: cfg.HostTools.GPU, MacName: cfg.HostTools.MacName, Applications: cfg.HostTools.Applications}
				served, err = b.hostTools.Serve(settings)
			}
			if err != nil {
				// Why is the app's to say to its user, here: an agent is
				// told what it can act on, and nothing of this Mac's.
				log.Printf("%s: its Host Tools cannot be run: %v", safeName, err)
				refused := "no program can be run on the Mac now: your user has to look into it"
				handlers.HostTool = func(context.Context, sandbox.HostToolRequest) sandbox.HostToolResult {
					return sandbox.HostToolResult{Refused: refused}
				}
			} else {
				defer served.Close()
				handlers.HostTool = served.Run
			}
		}
		if err := link.Serve(stream, handlers); err != nil {
			log.Printf("%s: its Link ended: %v", safeName, err)
		}
	}
}

// raiseHand takes note that the agent of a Terminal Session raised its
// hand, and tells the dashboard. The Link is trusted for nothing: a
// session the app did not open in that sandbox is refused, so that what
// runs in a workstation marks no session but one of its own sandbox's.
func (b *backend) raiseHand(sandboxID, sessionID string) (refused string) {
	orch, err := b.orchestrator()
	if err != nil || !orch.HasSession(sandboxID, sessionID) {
		return "this is not a session your user has open"
	}
	b.tell(sandbox.Update{SandboxID: sandboxID, Hand: &sandbox.Hand{Session: sessionID}})
	return ""
}

// Applications lists the folders of this Mac's /Applications, by name:
// what a Setup can name as a sandbox's Allowed Applications. There are
// none where Host Tools cannot be run.
func (b *backend) Applications() []string {
	if b.noHostTools != nil || b.hostTools == nil {
		return nil
	}
	names, err := b.hostTools.Applications()
	if err != nil {
		return nil
	}
	return names
}

// ACPBridgeCommand is the command line by which an ACP client has an
// agent started in a sandbox: this program, by its own path, as the
// sandbox's ACP Bridge. Where the program's path is not known, its name
// stands for it.
func (b *backend) ACPBridgeCommand(sandboxID, agent string) string {
	executable, err := os.Executable()
	if err != nil {
		executable = configstore.DirName
	}
	return acpBridgeCommandLine(executable, sandboxID, agent)
}

// SharedFolders lists the Shared Folders on this Mac's disk, by name.
func (b *backend) SharedFolders() ([]string, error) { return b.folders.Names() }

// RemoveSharedFolder deletes a Shared Folder from this Mac's disk. It
// is the one way one is deleted, and it refuses while a sandbox that is
// starting or running mounts the folder. folderMu is released across
// the disk walk so deleting one folder does not stall starts or deletes
// on other folders.
func (b *backend) RemoveSharedFolder(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	// Wait for an in-flight startup connect so orphaned containers from an
	// earlier run are removed before deleting a Shared Folder they may
	// still mount. Offline deletion (when no connect is in flight and the
	// VM is not connected) proceeds immediately.
	b.mu.Lock()
	wait := b.connectDone
	b.mu.Unlock()
	if wait != nil {
		select {
		case <-wait:
		case <-ctx.Done():
			return errors.New("checking whether an earlier run's containers still mount the Shared Folder timed out: try again in a moment")
		}
	}
	b.mu.Lock()
	pending := b.orphansPending
	b.mu.Unlock()
	if pending {
		_, _ = b.prepareVM(ctx, true)
		b.mu.Lock()
		pending = b.orphansPending
		problem := b.runtime.Problem
		b.mu.Unlock()
		if pending {
			if problem != "" {
				return errors.New(problem)
			}
			return errors.New("could not verify whether an earlier run's containers still mount the Shared Folder")
		}
	}

	b.folderMu.Lock()
	if b.removing[name] {
		b.folderMu.Unlock()
		return errors.New("the Shared Folder is already being deleted")
	}
	mounted := b.mounting[name] > 0
	if orch := b.currentOrchestrator(); orch != nil && orch.SharedFolderMounted(b.folders.Path(name)) {
		mounted = true
	}
	if mounted {
		b.folderMu.Unlock()
		return errors.New("the Shared Folder is in use by a running sandbox: stop those sandboxes first")
	}
	b.removing[name] = true
	b.folderMu.Unlock()

	defer func() {
		b.folderMu.Lock()
		delete(b.removing, name)
		b.folderMu.Unlock()
	}()
	return b.folders.Remove(name)
}

// ShowSharedFolder shows a Shared Folder in the Finder, in the folder
// that holds it.
func (b *backend) ShowSharedFolder(name string) error {
	if !sandbox.ValidSharedFolderName(name) {
		return fmt.Errorf("invalid Shared Folder name %q", name)
	}
	return mygo.Shell.RevealItem(b.folders.Path(name))
}

func (b *backend) Stop(sandboxID string) error {
	b.mu.Lock()
	var cancels []context.CancelFunc
	for entry := range b.starting[sandboxID] {
		cancels = append(cancels, entry.cancel)
	}
	orch := b.orch
	b.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	if orch != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return orch.Stop(ctx, sandboxID)
	}
	return nil
}

// RemoveHome deletes a sandbox's Home from the VM. A VM that does not
// answer is an error: the Home may be there, and a sandbox that was
// forgotten would leave it with no name to find it by.
func (b *backend) RemoveHome(sandboxID string) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	orch, err := b.ensureOrchestrator(ctx)
	if err != nil {
		return err
	}
	return orch.RemoveHome(ctx, sandboxID)
}

// RemoveHostToolScratch deletes a sandbox's Host Tool Scratch from this
// Mac's disk. When hostTools is available it deletes the Scratch (or
// returns nil if none exists) even if Host Tools could not be installed
// to run.
func (b *backend) RemoveHostToolScratch(sandboxID string) error {
	if b.hostTools == nil {
		return b.noHostTools
	}
	return b.hostTools.RemoveScratch(sandboxID)
}

// close stops every sandbox, as the app quits.
func (b *backend) close() {
	b.mu.Lock()
	var cancels []context.CancelFunc
	for _, entries := range b.starting {
		for entry := range entries {
			cancels = append(cancels, entry.cancel)
		}
	}
	orch := b.orch
	b.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	if orch != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		orch.Close(ctx)
		cancel()
	}
}

// backendTerminalConn wraps *orchestrator.TerminalSession so Close
// detaches the session and closes the stream synchronously (so UI code
// and raised-hand checks see the closure immediately) while hanging up
// the shell via Docker exec asynchronously off the UI thread.
type backendTerminalConn struct {
	*orchestrator.TerminalSession
	closeOnce sync.Once
}

func (c *backendTerminalConn) Close() error {
	c.closeOnce.Do(func() {
		c.Detach()
		go func() { _ = c.TerminalSession.Close() }()
	})
	return nil
}

// OpenTerminalSession starts a login shell in a sandbox's workstation,
// optionally inheriting the working directory of fromSessionID.
// The app installs no agent there, and starts none in a session: its
// user does both, in that shell.
func (b *backend) OpenTerminalSession(sandboxID, fromSessionID string) (dashboard.TerminalConn, error) {
	orch, err := b.orchestrator()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sess, err := orch.OpenTerminalSession(ctx, sandboxID, fromSessionID)
	if err != nil {
		return nil, err
	}
	return &backendTerminalConn{TerminalSession: sess}, nil
}

// PasteImage writes validated clipboard image bytes into a running
// sandbox's workstation under /tmp/zeolite/paste.
func (b *backend) PasteImage(sandboxID string, data []byte) (dashboard.PastedImage, error) {
	mime, ext, ok := sandbox.DetectPasteImage(data)
	if !ok {
		return dashboard.PastedImage{}, errors.New("clipboard data is not a supported image")
	}
	data = sandbox.StripPasteImageMetadata(data)
	orch, err := b.orchestrator()
	if err != nil {
		return dashboard.PastedImage{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	p, err := orch.PasteImage(ctx, sandboxID, ext, data)
	if err != nil {
		return dashboard.PastedImage{}, err
	}
	return dashboard.PastedImage{Path: p, MIME: mime, Data: bytes.Clone(data)}, nil
}

func withinHostDir(p, dir string) (string, bool) {
	if dir == "" || dir == "." || dir == string(filepath.Separator) {
		return "", false
	}
	if p == dir {
		return "", true
	}
	return strings.CutPrefix(p, dir+string(filepath.Separator))
}

func mapSharedFolderImage(p, mounted string) (dashboard.PastedImage, bool) {
	if mounted == "" {
		return dashboard.PastedImage{}, false
	}
	cleanMounted := filepath.Clean(mounted)
	if rel, ok := withinHostDir(p, cleanMounted); ok && rel != "" {
		return dashboard.PastedImage{Path: sandbox.SharedFolderPath + "/" + filepath.ToSlash(rel)}, true
	}
	if realMounted, err := filepath.EvalSymlinks(cleanMounted); err == nil {
		if rel, ok := withinHostDir(p, realMounted); ok && rel != "" {
			return dashboard.PastedImage{Path: sandbox.SharedFolderPath + "/" + filepath.ToSlash(rel)}, true
		}
	}
	return dashboard.PastedImage{}, false
}

// PasteImageFile makes an explicitly pasted or dropped image file of
// this Mac available in a running sandbox's workstation. Files inside
// the Shared Folders' root are never read by the app: paths inside the
// sandbox's own mounted Shared Folder are mapped by text alone, and any
// other Shared Folder path (or symlink resolving into one) is refused.
func (b *backend) PasteImageFile(sandboxID, hostPath string) (dashboard.PastedImage, error) {
	if !filepath.IsAbs(hostPath) || strings.ContainsRune(hostPath, 0) || !sandbox.IsPasteImagePath(hostPath) {
		return dashboard.PastedImage{}, errors.New("not a supported image file path")
	}
	orch, err := b.orchestrator()
	if err != nil {
		return dashboard.PastedImage{}, err
	}
	cleanPath := filepath.Clean(hostPath)
	sharedRoot := filepath.Clean(b.folders.Root())
	mounted := orch.SharedFolderOf(sandboxID)
	if _, inRoot := withinHostDir(cleanPath, sharedRoot); inRoot {
		if mapped, ok := mapSharedFolderImage(cleanPath, mounted); ok {
			return mapped, nil
		}
		return dashboard.PastedImage{}, errors.New("the image is in a Shared Folder this sandbox does not mount")
	}
	resolved, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		return dashboard.PastedImage{}, err
	}
	inSharedRoot := false
	if _, ok := withinHostDir(resolved, sharedRoot); ok {
		inSharedRoot = true
	} else if realRoot, err := filepath.EvalSymlinks(sharedRoot); err == nil {
		_, inSharedRoot = withinHostDir(resolved, realRoot)
	}
	if inSharedRoot {
		if mapped, ok := mapSharedFolderImage(resolved, mounted); ok {
			return mapped, nil
		}
		return dashboard.PastedImage{}, errors.New("the image is in a Shared Folder this sandbox does not mount")
	}
	fd, err := syscall.Open(resolved, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return dashboard.PastedImage{}, err
	}
	f := os.NewFile(uintptr(fd), resolved)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return dashboard.PastedImage{}, err
	}
	if !info.Mode().IsRegular() {
		return dashboard.PastedImage{}, errors.New("not a regular image file")
	}
	if info.Size() <= 0 || info.Size() > sandbox.MaxPasteImageBytes {
		return dashboard.PastedImage{}, errors.New("image file size is out of range")
	}
	data, err := io.ReadAll(io.LimitReader(f, sandbox.MaxPasteImageBytes+1))
	if err != nil {
		return dashboard.PastedImage{}, err
	}
	if len(data) == 0 || len(data) > sandbox.MaxPasteImageBytes {
		return dashboard.PastedImage{}, errors.New("image file size is out of range")
	}
	return b.PasteImage(sandboxID, data)
}

func (b *backend) browserDial(sandboxID string) (viewport.Dial, error) {
	orch, err := b.orchestrator()
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) (io.ReadWriteCloser, error) {
		return orch.DialWorkstation(ctx, sandboxID, sandbox.BrowserPort)
	}, nil
}

func (b *backend) OpenBrowser(sandboxID string) (dashboard.BrowserConn, error) {
	dial, err := b.browserDial(sandboxID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	browser, err := viewport.OpenBrowser(ctx, dial, sandbox.BrowserPort)
	if err != nil {
		return nil, err
	}
	return browser, nil
}

func (b *backend) OpenViewport(sandboxID, tab string) (dashboard.ViewportStream, error) {
	dial, err := b.browserDial(sandboxID)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stream, err := viewport.OpenCDP(ctx, dial, sandbox.BrowserPort, tab)
	if err != nil {
		return nil, err
	}
	return stream, nil
}
