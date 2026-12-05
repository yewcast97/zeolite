//go:build integration

// Package integration tests zeolite against a real Docker daemon: the
// Colima profile `zeolite`. Run it with
//
//	go test -tags integration ./integration/
//
// A gate that never opens is tested without the internet. The tests of an
// open gate ask a public service what address they are seen at, and skip
// where this Mac reaches none. The tests of virtualinterface_test.go need
// a fixture that is not part of the repository.
package integration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"

	"zeolite/internal/carrier"
	"zeolite/internal/hostwatch"
	"zeolite/internal/orchestrator"
	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
	"zeolite/internal/sandboximage"
)

// Addresses reserved for documentation: no host has one, so a packet to
// one is answered by nobody.
const (
	// elsewhere is an expected exit address that is nobody's.
	elsewhere = "203.0.113.7"
	// silentProbeURL is a probe URL that nobody answers.
	silentProbeURL = "https://192.0.2.1/"
)

// Endpoints on the public internet that the tests reach.
const (
	// publicProbeURL answers with the caller's address as plain text.
	publicProbeURL = "https://api.ipify.org"
	// publicTimezoneURL answers with the IANA timezone of the caller's address.
	publicTimezoneURL = "https://ipinfo.io/timezone"
	// publicDownloadURL is a file that takes minutes to download.
	publicDownloadURL = "https://ash-speed.hetzner.com/10GB.bin"
	// publicSSHHost answers a TCP connection on port 22 with a banner.
	publicSSHHost = "github.com"
)

// testResolver is the resolver the tests' sandboxes use.
var testResolver = netip.MustParseAddr(sandbox.DefaultResolver)

var (
	orch    *orchestrator.Orchestrator
	updates = &recorder{status: map[string]sandbox.Status{}}
)

// recorder keeps the Updates the orchestrator sends.
type recorder struct {
	mu          sync.Mutex
	status      map[string]sandbox.Status
	gate        map[string]sandbox.GateTelemetry
	workstation map[string]sandbox.WorkstationStatus
	// locks are the times a sandbox's open gate locked, and why.
	locks map[string][]locking
	// said is every status a sandbox had, in order, with when.
	said map[string][]statusAt
	// mcpCalls are the messages that crossed a sandbox's MCP bridges.
	mcpCalls map[string][]sandbox.MCPCall
	// hands are the Terminal Sessions whose agents raised their hands,
	// by sandbox, in order.
	hands map[string][]string
	// gateTaps are told every word of a sandbox's gate, as it comes.
	gateTaps map[string]func(time.Time, sandbox.GateTelemetry)
	// standIns records whether each started sandbox allows stand-in addresses.
	standIns map[string]bool
}

func (r *recorder) setStandIns(id string, standIns bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.standIns == nil {
		r.standIns = map[string]bool{}
	}
	r.standIns[id] = standIns
}

func (r *recorder) standInsOf(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.standIns[id]
}

// tapGate has every word of a sandbox's gate told to tap, from now on.
func (r *recorder) tapGate(id string, tap func(time.Time, sandbox.GateTelemetry)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gateTaps == nil {
		r.gateTaps = map[string]func(time.Time, sandbox.GateTelemetry){}
	}
	r.gateTaps[id] = tap
}

// statusAt is a status a sandbox had from one moment on.
type statusAt struct {
	at     time.Time
	status sandbox.Status
}

// locking is one time an open gate locked.
type locking struct {
	at     time.Time
	reason sandbox.LockReason
}

func (r *recorder) listen(u sandbox.Update) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case u.Status != nil:
		if r.status[u.SandboxID].State == sandbox.StateGateOpen && u.Status.State == sandbox.StateGateLocked {
			if r.locks == nil {
				r.locks = map[string][]locking{}
			}
			r.locks[u.SandboxID] = append(r.locks[u.SandboxID], locking{time.Now(), u.Status.LockReason})
		}
		r.status[u.SandboxID] = *u.Status
		if r.said == nil {
			r.said = map[string][]statusAt{}
		}
		r.said[u.SandboxID] = append(r.said[u.SandboxID], statusAt{time.Now(), *u.Status})
	case u.Gate != nil:
		if r.gate == nil {
			r.gate = map[string]sandbox.GateTelemetry{}
		}
		r.gate[u.SandboxID] = *u.Gate
		if tap := r.gateTaps[u.SandboxID]; tap != nil {
			tap(time.Now(), *u.Gate)
		}
	case u.Workstation != nil:
		if r.workstation == nil {
			r.workstation = map[string]sandbox.WorkstationStatus{}
		}
		r.workstation[u.SandboxID] = *u.Workstation
	case u.Hand != nil:
		if r.hands == nil {
			r.hands = map[string][]string{}
		}
		r.hands[u.SandboxID] = append(r.hands[u.SandboxID], u.Hand.Session)
	case u.MCPCall != nil:
		if r.mcpCalls == nil {
			r.mcpCalls = map[string][]sandbox.MCPCall{}
		}
		r.mcpCalls[u.SandboxID] = append(r.mcpCalls[u.SandboxID], *u.MCPCall)
	}
}

// mcpCallsOf are the messages that crossed a sandbox's MCP bridges, in
// the order they were reported.
func (r *recorder) mcpCallsOf(id string) []sandbox.MCPCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sandbox.MCPCall(nil), r.mcpCalls[id]...)
}

// handsOf are the sessions of a sandbox whose agents raised their
// hands, in order.
func (r *recorder) handsOf(id string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.hands[id]...)
}

// since returns the statuses a sandbox has had from a moment on, in
// order: also one it had for less time than a test takes to look.
func (r *recorder) since(id string, from time.Time) []sandbox.Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []sandbox.Status
	for _, s := range r.said[id] {
		if !s.at.Before(from) {
			out = append(out, s.status)
		}
	}
	return out
}

func (r *recorder) statusOf(id string) sandbox.Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status[id]
}

// noteLocks logs, when the test ends, each time the sandbox's open gate
// locked from now on, and what its gatekeeper said meanwhile of probes
// nobody answered. A lock ends every connection of the sandbox's: a
// test that fails for one the test did not cause says so with this.
func noteLocks(t *testing.T, id string) {
	t.Helper()
	began := time.Now()
	t.Cleanup(func() {
		updates.mu.Lock()
		locks := append([]locking(nil), updates.locks[id]...)
		updates.mu.Unlock()
		for _, l := range locks {
			if l.at.After(began) {
				t.Logf("%s: its open gate locked %v into the test: %s", id, l.at.Sub(began).Round(100*time.Millisecond), l.reason)
			}
		}
		// The gatekeeper writes its reports on standard output and what
		// went wrong on standard error, each line with its time here.
		out, _ := docker("logs", "--timestamps", "--since", began.UTC().Format(time.RFC3339Nano), orchestrator.GatekeeperContainer(id))
		for _, line := range strings.Split(out, "\n") {
			stamp, said, ok := strings.Cut(line, " gatekeeper: ")
			if !ok {
				continue
			}
			when := stamp
			if at, err := time.Parse(time.RFC3339Nano, stamp); err == nil {
				when = at.Sub(began).Round(100 * time.Millisecond).String()
			}
			t.Logf("%s: its gatekeeper said %s into the test: %s", id, when, said)
		}
	})
}

func (r *recorder) gateOf(id string) sandbox.GateTelemetry {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gate[id]
}

func (r *recorder) workstationOf(id string) (sandbox.WorkstationStatus, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	w, ok := r.workstation[id]
	return w, ok
}

var testInstance string

func TestMain(m *testing.M) {
	ctx := context.Background()
	var raw [4]byte
	_, _ = rand.Read(raw[:])
	testInstance = "test-" + hex.EncodeToString(raw[:])
	var err error
	orch, err = orchestrator.NewForInstance(ctx, orchestrator.ColimaEndpoint(), testInstance, updates.listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "integration tests need the Colima profile `zeolite`:", err)
		os.Exit(1)
	}
	if err := orch.RemoveOrphans(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "removing orphans:", err)
		os.Exit(1)
	}
	if err := orch.LoadBackstop(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "loading the backstop:", err)
		os.Exit(1)
	}
	code := m.Run()
	orch.Close(ctx)
	os.Exit(code)
}

// docker runs the docker command against the test daemon and returns
// what it printed, with its exit code.
func docker(args ...string) (string, int) { return dockerWith(nil, "", args...) }

// dockerWith is docker with variables added to the command's own
// environment, and text on its standard input: what must be on no
// command line, where every program of this Mac reads it, crosses so.
func dockerWith(env []string, stdin string, args ...string) (string, int) {
	cmd := exec.Command("docker", append([]string{"-H", orchestrator.ColimaEndpoint()}, args...)...)
	cmd.Env = append(os.Environ(), env...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	code := 0
	if err != nil {
		code = 1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
	}
	return out.String(), code
}

// inSandbox runs a shell command in a sandbox's workstation as the agent.
func inSandbox(id, script string) (string, int) {
	return docker("exec", orchestrator.WorkstationContainer(id), "sh", "-c", script)
}

// inLoginShell runs a shell command in a sandbox's workstation as a
// Terminal Session's shell would: in a login shell, which finds what the
// workstation's user installed under the home.
func inLoginShell(id, script string) (string, int) {
	return docker("exec", "-w", "/workspace", orchestrator.WorkstationContainer(id), "bash", "--login", "-c", script)
}

// start starts a sandbox, and stops it when the test ends.
func start(t *testing.T, cfg sandbox.Config, packs []pack.Manifest, conditionsMet func() bool) {
	t.Helper()
	startWith(t, cfg, packs, orchestrator.StartOptions{ConditionsMet: conditionsMet})
}

// theCarrier is the Carrier's program, put on the disk once for the
// tests as the app puts it there at launch.
var theCarrier = sync.OnceValues(func() (*carrier.Program, error) {
	dir, err := os.MkdirTemp("", "zeolite-test-carrier-")
	if err != nil {
		return nil, err
	}
	return carrier.Install(dir)
})

// carry starts a sandbox's real Carrier, under the Carrier Wall, as the
// app does.
func carry(t *testing.T, sandboxID string) func(sandbox.CarrierConfig, io.ReadWriteCloser, func(sandbox.CarrierReport), func(error)) (orchestrator.Carrier, error) {
	return func(cfg sandbox.CarrierConfig, stream io.ReadWriteCloser, report func(sandbox.CarrierReport), ended func(error)) (orchestrator.Carrier, error) {
		program, err := theCarrier()
		if err != nil {
			return nil, err
		}
		c, err := program.Start(cfg, stream, carrier.Events{
			Report: report,
			Said:   func(line string) { t.Logf("%s: %s", sandboxID, line) },
			Ended:  ended,
		})
		return c, err
	}
}

// appSandboxID is the shape of the ID the app gives a sandbox. A test's
// sandbox has another: no test deletes the Home of a sandbox of the
// app's.
var appSandboxID = regexp.MustCompile(`^s[0-9a-f]{10}$`)

// freshHome deletes the Home of a test's sandbox, now and when the test
// ends, after its sandbox was stopped: a test starts on an empty Home,
// as a new sandbox does, and leaves none in the VM. A Home is deleted
// by the test's own ID alone: nothing here lists volumes.
func freshHome(t *testing.T, sandboxID string) {
	t.Helper()
	if appSandboxID.MatchString(sandboxID) {
		t.Fatalf("%q is shaped like the ID of a sandbox of the app's: no test deletes such a Home", sandboxID)
	}
	remove := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if err := orch.RemoveHome(ctx, sandboxID); err != nil {
			t.Errorf("deleting the Home of the test's sandbox %s: %v", sandboxID, err)
		}
	}
	// Clear any leftover containers from an aborted prior test run so
	// the initial RemoveHome does not fail with "volume is in use".
	docker("rm", "-f", "-v", orchestrator.WorkstationContainer(sandboxID), orchestrator.GatekeeperContainer(sandboxID))
	remove()
	// Registered before the sandbox's stop, so that it runs after it.
	t.Cleanup(remove)
}

// startWith is start with everything a sandbox can be given, on an
// empty Home. A sandbox that is given no Carrier gets the real one.
func startWith(t *testing.T, cfg sandbox.Config, packs []pack.Manifest, opts orchestrator.StartOptions) {
	t.Helper()
	freshHome(t, cfg.ID)
	startAgain(t, cfg, packs, opts)
}

// startAgain starts a sandbox on the Home it has, as the app starts one
// that was stopped, and stops it when the test ends. The image of its
// workstation is built first where it is not there, by a sandbox whose
// gate opens: the test's own may be one whose gate never does.
func startAgain(t *testing.T, cfg sandbox.Config, packs []pack.Manifest, opts orchestrator.StartOptions) {
	t.Helper()
	built(t, packs)
	startUnbuilt(t, cfg, packs, opts)
}

// workstationImage is the tag of the image of a workstation with these
// packs, in the test daemon.
func workstationImage(t *testing.T, packs []pack.Manifest) string {
	t.Helper()
	arch, code := docker("version", "--format", "{{.Server.Arch}}")
	if code != 0 {
		t.Fatalf("asking the test daemon for its architecture: %s", arch)
	}
	image, err := sandboximage.Workstation(trimmed(arch), packs)
	if err != nil {
		t.Fatal(err)
	}
	return image.Tag
}

// builderConfig configures the temporary builder sandbox that populates
// Docker's workstation image cache for built(t, packs).
func builderConfig(t *testing.T) sandbox.Config {
	t.Helper()
	return openConfig(t, "builder")
}

// built makes sure the image of a workstation with these packs is
// there. An image is built by way of its sandbox's gate, so a sandbox
// whose gate never opens builds none: where the image is not there, a
// sandbox whose gate opens is started for it, and stopped. A test of a
// gate that stays locked then needs the internet only when its image is
// new, and skips where there is none.
func built(t *testing.T, packs []pack.Manifest) {
	t.Helper()
	tag := workstationImage(t, packs)
	if _, code := docker("image", "inspect", tag); code == 0 {
		return
	}
	cfg := builderConfig(t)
	const tries = 3
	for try := 1; ; try++ {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		err := orch.Start(ctx, cfg, packs, orchestrator.StartOptions{Carry: carry(t, cfg.ID)})
		cancel()
		orch.Stop(context.Background(), cfg.ID)
		if removeErr := orch.RemoveHome(context.Background(), cfg.ID); removeErr != nil {
			t.Errorf("deleting the Home of the sandbox that built an image: %v", removeErr)
		}
		if err == nil {
			return
		}
		if try == tries {
			t.Fatalf("building the image of a workstation by way of an open gate (%d times): %v", tries, err)
		}
		t.Logf("building %s failed (try %d/%d), retrying: %v", tag, try, tries, err)
		time.Sleep(3 * time.Second)
	}
}

// ensureWorkstationBaseCached ensures the base workstation image AND its
// intermediate apt-get layer are present in Docker's local build cache.
// On Docker 29 with the containerd image store, `docker rmi` without
// --no-prune can remove the untagged intermediate apt-get layer while
// leaving the final base image tagged (showing <missing> in history),
// forcing pack builds to re-run the 430 MB Debian apt-get step. When
// that intermediate layer is missing and the base image is unused, we
// rebuild the base image once via builderConfig so pack-build tests run
// only the pack's own step.
func ensureWorkstationBaseCached(t *testing.T) {
	t.Helper()
	built(t, nil)
	baseTag := workstationImage(t, nil)
	out, code := docker("history", "--no-trunc", "--format", "{{.ID}}\t{{.CreatedBy}}", baseTag)
	if code != 0 {
		return
	}
	missing := false
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "userdel --remove node") && strings.HasPrefix(strings.TrimSpace(line), "<missing>") {
			missing = true
			break
		}
	}
	if !missing {
		return
	}
	if _, rmiCode := docker("rmi", baseTag); rmiCode == 0 {
		built(t, nil)
	}
}

// startUnbuilt is startAgain without the image built first: the
// sandbox builds its own, by way of its own gate, where it is not there.
func startUnbuilt(t *testing.T, cfg sandbox.Config, packs []pack.Manifest, opts orchestrator.StartOptions) {
	t.Helper()
	updates.setStandIns(cfg.ID, len(cfg.AllowedInterfaces) > 0 && cfg.AllowedInterfaces[0].StandInAddresses)
	if opts.Carry == nil {
		opts.Carry = carry(t, cfg.ID)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	t.Cleanup(func() { orch.Stop(context.Background(), cfg.ID) })
	if err := orch.Start(ctx, cfg, packs, opts); err != nil {
		t.Fatalf("starting %s: %v", cfg.Name, err)
	}
}

// newConfig is a new sandbox's config, but that its gate keeps no Hold:
// most tests are of a gate that cuts, and a test of a Hold says so.
func newConfig(id, name string) sandbox.Config {
	cfg := sandbox.NewConfig(id, name)
	cfg.Gate.Hold = false
	return cfg
}

// lockedConfig is a sandbox whose gate never opens:
// nobody answers its probe. Its one Allowed Interface is this Mac's
// loopback, which is up, has an address, and leads to no public address:
// nothing of the sandbox leaves this Mac. It is all a test of a pod's
// lifecycle needs, and it runs where there is no internet.
func lockedConfig(id, name string) sandbox.Config {
	cfg := newConfig(id, name)
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{{Name: "lo0", ExpectedExitAddresses: []string{elsewhere}}}
	cfg.Gate.ProbeURLs = []string{silentProbeURL}
	return cfg
}

// silentProbe is where the packets of lockedConfig's probe go.
var silentProbe = netip.MustParseAddrPort("192.0.2.1:443")

// interfaceWay is what the test process learned by probing one of this
// Mac's Interfaces with IP_BOUND_IF: its exit address, a probe URL that
// answered there, its resolver, whether names are answered with stand-in
// addresses, and reachable HTTP port-80 targets.
type interfaceWay struct {
	name      string
	exit      string
	probeURL  string
	probeURLs []string
	resolver  string
	standIns  bool
	httpAddrs []netip.Addr
	httpHost  string
}

var (
	waysMu sync.Mutex
	ways   = map[string]*interfaceWay{}
)

// sandboxResolver inspects a running sandbox's gatekeeper for the IPv4
// resolver configured in its HostConfig.Dns, falling back to testResolver.
func sandboxResolver(sandboxID string) netip.Addr {
	if out, code := docker("inspect", "-f", "{{range .HostConfig.Dns}}{{.}}{{end}}", orchestrator.GatekeeperContainer(sandboxID)); code == 0 {
		if addr, err := netip.ParseAddr(trimmed(out)); err == nil && addr.Is4() {
			return addr
		}
	}
	return testResolver
}

// probeHTTPKeepAlive checks that addr answers two sequential HTTP/1.1
// HEAD requests on a single TCP port-80 connection over rawDialer,
// matching both one-shot HTTP probes and keptScript in hold_test.go.
func probeHTTPKeepAlive(ctx context.Context, rawDialer *net.Dialer, addr netip.Addr, host string) bool {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := rawDialer.DialContext(dialCtx, "tcp4", net.JoinHostPort(addr.String(), "80"))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if host == "" {
		host = addr.String()
	}
	req := fmt.Sprintf("HEAD / HTTP/1.1\r\nHost: %s\r\n\r\n", host)
	readHead := func() (string, bool) {
		var buf [4096]byte
		var resp strings.Builder
		for resp.Len() < 4096 {
			n, rerr := conn.Read(buf[:])
			if n > 0 {
				resp.Write(buf[:n])
				if strings.Contains(resp.String(), "\r\n\r\n") {
					return resp.String(), true
				}
			}
			if rerr != nil {
				return "", false
			}
		}
		return "", false
	}
	for i := range 2 {
		if _, err := io.WriteString(conn, req); err != nil {
			return false
		}
		head, ok := readHead()
		if !ok || !strings.HasPrefix(head, "HTTP/") {
			return false
		}
		if i == 0 && strings.Contains(strings.ToLower(head), "connection: close") {
			return false
		}
	}
	return true
}

// httpTargetsFor returns a public hostname and up to three distinct IPv4
// addresses reachable on TCP port 80 with HTTP/1.1 keep-alive over w.
// When w answers names with stand-in addresses, callers resolve names
// inside the sandbox so the sandbox's own mapping is used.
func httpTargetsFor(w *interfaceWay) (string, []netip.Addr) {
	if w == nil {
		return "one.one.one.one", []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	waysMu.Lock()
	addrs := append([]netip.Addr(nil), w.httpAddrs...)
	host := w.httpHost
	waysMu.Unlock()
	if host != "" && (w.standIns || len(addrs) > 0) {
		return host, addrs
	}
	if w.standIns {
		waysMu.Lock()
		w.httpHost = standInName
		waysMu.Unlock()
		return standInName, nil
	}
	fallback := []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	rawDialer, err := boundDialer(w.name)
	if err != nil {
		return "one.one.one.one", fallback
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	seen := map[netip.Addr]bool{}
	var found []netip.Addr
	foundHost := ""
	tryAddr := func(name string, cand netip.Addr) bool {
		if !cand.Is4() || !sandbox.PublicAddress(cand) || seen[cand] {
			return false
		}
		seen[cand] = true
		ok := true
		for range 2 {
			if !probeHTTPKeepAlive(ctx, rawDialer, cand, name) {
				ok = false
				break
			}
		}
		if ok {
			if foundHost == "" {
				foundHost = name
			}
			found = append(found, cand)
			return true
		}
		return false
	}
	if w.resolver == sandbox.DefaultResolver {
		for _, literal := range []string{"1.1.1.1", "1.0.0.1"} {
			if ip, err := netip.ParseAddr(literal); err == nil {
				tryAddr("one.one.one.one", ip)
			}
		}
	}
	for _, name := range []string{"checkip.amazonaws.com", "ash-speed.hetzner.com", "ifconfig.me", "example.com", "icanhazip.com"} {
		if len(found) >= 3 {
			break
		}
		ips, err := lookupIPv4On(ctx, rawDialer, w.resolver, name, false)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			tryAddr(name, ip)
			if len(found) >= 3 {
				break
			}
		}
	}
	if len(found) > 0 {
		waysMu.Lock()
		w.httpAddrs = append([]netip.Addr(nil), found...)
		w.httpHost = foundHost
		waysMu.Unlock()
		return foundHost, found
	}
	return "one.one.one.one", fallback
}

// resolverCandidates lists public IPv4 resolvers tried in order when
// probing an Interface: sandbox.DefaultResolver first, then well-known
// public fallbacks if UDP 53 to 1.1.1.1 is dropped on that link.
var resolverCandidates = []string{sandbox.DefaultResolver, "9.9.9.9", "8.8.8.8", "223.5.5.5"}

// boundDialer returns a net.Dialer whose sockets are bound to iface via
// IP_BOUND_IF, matching how the Carrier and probes leave this Mac.
func boundDialer(iface string) (*net.Dialer, error) {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	bound := func(_, _ string, raw syscall.RawConn) error {
		var sockErr error
		if err := raw.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, ifi.Index)
		}); err != nil {
			return err
		}
		return sockErr
	}
	return &net.Dialer{Timeout: 10 * time.Second, Control: bound}, nil
}

// probeResolver discovers whether a tunnel Interface answers names with
// stand-in addresses via sandbox.DefaultResolver, and otherwise picks a
// public IPv4 resolver reachable over UDP 53 on rawDialer.
func probeResolver(rawDialer *net.Dialer, tunnel bool) (resolver string, standIns bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if tunnel {
		if addrs, err := queryResolverUDP(ctx, rawDialer, sandbox.DefaultResolver, standInName, 2*time.Second); err == nil {
			for _, a := range addrs {
				if sandbox.StandInAddress(a) {
					return sandbox.DefaultResolver, true
				}
			}
		}
	}
	probeHosts := []string{"ifconfig.me", "icanhazip.com", standInName}
	for _, cand := range resolverCandidates {
		ok := true
		for _, host := range probeHosts {
			addrs, qerr := queryResolverUDP(ctx, rawDialer, cand, host, 1500*time.Millisecond)
			if qerr != nil || len(addrs) == 0 {
				ok = false
				break
			}
		}
		if ok {
			return cand, false
		}
	}
	return sandbox.DefaultResolver, false
}

// physicalResolver returns a public IPv4 resolver reachable over UDP 53
// on this Mac's Physical Interface.
func physicalResolver() string {
	iface, err := physicalInterface()
	if err != nil {
		return sandbox.DefaultResolver
	}
	if w, err := probeWay(iface); err == nil {
		return w.resolver
	}
	rawDialer, err := boundDialer(iface)
	if err != nil {
		return sandbox.DefaultResolver
	}
	r, _ := probeResolver(rawDialer, false)
	return r
}

// reachableProbeURL returns a public probe URL that answered on the
// active Interface, falling back to publicProbeURL if none answered.
func reachableProbeURL() string {
	if def, err := defaultInterface(); err == nil && strings.HasPrefix(def, "utun") {
		if w, err := probeWay(def); err == nil && w.probeURL != "" {
			return w.probeURL
		}
	}
	if phys, err := physicalInterface(); err == nil {
		if w, err := probeWay(phys); err == nil && w.probeURL != "" {
			return w.probeURL
		}
	}
	return publicProbeURL
}

// packDNSA builds a single-question IPv4 (A) DNS query.
func packDNSA(host string) (uint16, []byte, error) {
	fqdn := host
	if !strings.HasSuffix(fqdn, ".") {
		fqdn += "."
	}
	qname, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return 0, nil, err
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])
	id := binary.BigEndian.Uint16(idBytes[:])
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	query, err := msg.Pack()
	return id, query, err
}

func parseDNSA(id uint16, pkt []byte) ([]netip.Addr, bool, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	if err != nil || !hdr.Response || hdr.ID != id {
		return nil, false, fmt.Errorf("unexpected DNS reply")
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, false, err
	}
	if hdr.Truncated {
		return nil, true, nil
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, false, fmt.Errorf("DNS lookup failed: %s", hdr.RCode)
	}
	var out []netip.Addr
	for {
		ah, err := p.AnswerHeader()
		if err == dnsmessage.ErrSectionDone {
			break
		}
		if err != nil {
			return nil, false, err
		}
		if ah.Class == dnsmessage.ClassINET && ah.Type == dnsmessage.TypeA {
			r, err := p.AResource()
			if err != nil {
				return nil, false, err
			}
			out = append(out, netip.AddrFrom4(r.A))
			continue
		}
		if err := p.SkipAnswer(); err != nil {
			return nil, false, err
		}
	}
	return out, false, nil
}

func queryResolverUDP(ctx context.Context, rawDialer *net.Dialer, resolver, host string, timeout time.Duration) ([]netip.Addr, error) {
	id, query, err := packDNSA(host)
	if err != nil {
		return nil, err
	}
	conn, err := rawDialer.DialContext(ctx, "udp4", resolver+":53")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	addrs, truncated, err := parseDNSA(id, buf[:n])
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, fmt.Errorf("truncated DNS reply")
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IPv4 address for %s", host)
	}
	return addrs, nil
}

func queryResolverTCP(ctx context.Context, rawDialer *net.Dialer, resolver, host string, timeout time.Duration) ([]netip.Addr, error) {
	id, query, err := packDNSA(host)
	if err != nil {
		return nil, err
	}
	tcpCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := rawDialer.DialContext(tcpCtx, "tcp4", resolver+":53")
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := tcpCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(query)))
	copy(framed[2:], query)
	if _, err := conn.Write(framed); err != nil {
		return nil, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	reply := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, err
	}
	addrs, _, err := parseDNSA(id, reply)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IPv4 address for %s", host)
	}
	return addrs, nil
}

// lookupIPv4On resolves host directly against a public IPv4 resolver
// over rawDialer (bound to one Interface), trying UDP4 first and
// falling back to TCP4 (and backup resolvers when standIns is false).
func lookupIPv4On(ctx context.Context, rawDialer *net.Dialer, preferred, host string, standIns bool) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		return []netip.Addr{ip}, nil
	}
	var order []string
	if preferred != "" {
		order = append(order, preferred)
	}
	if !standIns {
		for _, c := range resolverCandidates {
			if c != preferred {
				order = append(order, c)
			}
		}
	}
	var lastErr error
	for _, resolver := range order {
		if addrs, err := queryResolverUDP(ctx, rawDialer, resolver, host, 1500*time.Millisecond); err == nil {
			return addrs, nil
		} else {
			lastErr = err
		}
		if addrs, err := queryResolverTCP(ctx, rawDialer, resolver, host, 3*time.Second); err == nil {
			return addrs, nil
		} else {
			lastErr = err
		}
	}
	return nil, lastErr
}

// probeWay asks the public probe URLs over sockets bound to iface with
// IP_BOUND_IF, returning the exit address, probe URL, resolver and
// stand-in status seen on that Interface. Only a successful reading is
// cached so a transient failure does not persist.
func probeWay(iface string) (*interfaceWay, error) {
	waysMu.Lock()
	if w := ways[iface]; w != nil {
		waysMu.Unlock()
		return w, nil
	}
	waysMu.Unlock()

	rawDialer, err := boundDialer(iface)
	if err != nil {
		return nil, err
	}
	resolver, standIns := probeResolver(rawDialer, !hasHardwareAddress(iface))
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := lookupIPv4On(ctx, rawDialer, resolver, host, standIns)
				if err != nil {
					return nil, err
				}
				var lastErr error
				for _, ip := range ips {
					if !sandbox.CarriesTo(ip, standIns) {
						continue
					}
					c, derr := rawDialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
					if derr == nil {
						return c, nil
					}
					lastErr = derr
				}
				if lastErr == nil {
					return nil, fmt.Errorf("no carried address for %s", host)
				}
				return nil, lastErr
			},
		},
	}
	allCandidates := append([]string(nil), sandbox.DefaultProbeURLs...)
	allCandidates = append(allCandidates, publicProbeURL)
	var preferredCandidates []string
	if !standIns && resolver != sandbox.DefaultResolver {
		for _, u := range sandbox.DefaultProbeURLs {
			if !strings.Contains(u, "icanhazip.com") {
				preferredCandidates = append(preferredCandidates, u)
			}
		}
	}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		candidates := allCandidates
		if attempt == 0 && len(preferredCandidates) > 0 {
			candidates = preferredCandidates
		}
		probeCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		type result struct {
			addr string
			url  string
			err  error
		}
		results := make(chan result, len(candidates))
		for _, u := range candidates {
			go func(u string) {
				req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, u, nil)
				if err != nil {
					results <- result{err: err}
					return
				}
				res, err := client.Do(req)
				if err != nil {
					results <- result{err: err}
					return
				}
				body, err := io.ReadAll(io.LimitReader(res.Body, 64))
				res.Body.Close()
				if err != nil {
					results <- result{err: err}
					return
				}
				addr, err := sandbox.ParsePublicIPv4(string(body))
				if err != nil {
					results <- result{err: fmt.Errorf("%s answered %q: %w", u, body, err)}
					return
				}
				results <- result{addr: addr.String(), url: u}
			}(u)
		}
		var answered []result
		for range candidates {
			r := <-results
			if r.err != nil {
				lastErr = r.err
				continue
			}
			answered = append(answered, r)
		}
		cancel()
		if len(answered) > 0 {
			exit := answered[0].addr
			firstURL := answered[0].url
			var urls []string
			for _, u := range sandbox.DefaultProbeURLs {
				for _, r := range answered {
					if r.url == u && r.addr == exit {
						urls = append(urls, u)
						break
					}
				}
			}
			if len(urls) == 0 {
				urls = []string{firstURL}
			} else {
				firstURL = urls[0]
			}
			w := &interfaceWay{
				name:      iface,
				exit:      exit,
				probeURL:  firstURL,
				probeURLs: urls,
				resolver:  resolver,
				standIns:  standIns,
			}
			waysMu.Lock()
			ways[iface] = w
			waysMu.Unlock()
			return w, nil
		}
	}
	return nil, lastErr
}

// newRedactor returns a function that removes secrets, this Mac's
// physical exit address, and (when a tunnel carries default traffic)
// that tunnel's exit address from text before it reaches a test log.
// Secrets are replaced longest-first so a shorter secret never leaves
// part of a longer one behind. If the active way's exit address cannot
// be read, redaction fails closed and withholds the text rather than
// risk logging it.
func newRedactor(secrets map[string]string) func(string) string {
	all := make(map[string]string, len(secrets)+2)
	for k, v := range secrets {
		all[k] = v
	}
	tunnelActive := false
	if def, err := defaultInterface(); err == nil && strings.HasPrefix(def, "utun") {
		tunnelActive = true
		w, err := probeWay(def)
		if err != nil {
			return redactWith("", false, all)
		}
		if _, exists := all[w.exit]; !exists {
			all[w.exit] = "this Mac's tunnel exit address"
		}
	}
	physical := ""
	physicalKnown := false
	if phys, err := physicalInterface(); err == nil {
		if w, err := probeWay(phys); err == nil {
			physical = w.exit
			physicalKnown = true
		}
	}
	return redactWith(physical, physicalKnown || tunnelActive, all)
}

func redactWith(physical string, known bool, secrets map[string]string) func(string) string {
	if !known {
		return func(string) string {
			return "[redacted: this Mac's exit address is unknown]"
		}
	}
	type secretEntry struct {
		secret string
		label  string
	}
	entries := make([]secretEntry, 0, len(secrets)+1)
	hasPhysical := false
	for secret, label := range secrets {
		if secret == "" {
			continue
		}
		if secret == physical {
			hasPhysical = true
		}
		entries = append(entries, secretEntry{secret: secret, label: label})
	}
	if !hasPhysical && physical != "" {
		entries = append(entries, secretEntry{secret: physical, label: "this Mac's physical exit address"})
	}
	sort.Slice(entries, func(i, j int) bool {
		if len(entries[i].secret) != len(entries[j].secret) {
			return len(entries[i].secret) > len(entries[j].secret)
		}
		return entries[i].secret < entries[j].secret
	})
	return func(text string) string {
		for _, e := range entries {
			text = strings.ReplaceAll(text, e.secret, "["+e.label+"]")
		}
		return text
	}
}

func TestRedactorLongestFirstAndFailsClosed(t *testing.T) {
	// Prefix overlap: longer secret must be replaced first so the
	// trailing suffix of the longer secret is never left behind.
	r := redactWith("198.51.100.1", true, map[string]string{
		"198.51.100.10": "the exit address",
		"secret":        "short",
		"secret-longer": "the API key",
	})
	got := r("seen at 198.51.100.10 and 198.51.100.1 with secret-longer and secret")
	want := "seen at [the exit address] and [this Mac's physical exit address] with [the API key] and [short]"
	if got != want {
		t.Errorf("redactWith = %q, want %q", got, want)
	}

	// Unknown exit address fails closed.
	closed := redactWith("", false, map[string]string{"secret": "the API key"})
	if got := closed("leaked 198.51.100.1 and secret"); strings.Contains(got, "198.51.100.1") || strings.Contains(got, "secret") {
		t.Errorf("redactWith when exit unknown leaked text: %q", got)
	}
}

// defaultInterface is the Interface of this Mac that a socket bound to
// none leaves by: a tunnel when one carries default traffic, or a
// Physical Interface otherwise.
var defaultInterface = sync.OnceValues(func() (string, error) {
	conn, err := net.Dial("udp4", "1.1.1.1:53")
	if err != nil {
		return "", err
	}
	defer conn.Close()
	local := conn.LocalAddr().(*net.UDPAddr).IP
	interfaces, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	for _, ifi := range interfaces {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(local) {
				return ifi.Name, nil
			}
		}
	}
	return "", fmt.Errorf("no interface of this Mac has %s", local)
})

func hasHardwareAddress(name string) bool {
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	return len(ifi.HardwareAddr) > 0 && ifi.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0
}

// physicalInterface is a Physical Interface of this Mac: up with an
// IPv4 address, a hardware address, and a default route through a
// router (such as en0 on Wi-Fi or Ethernet), even while a tunnel
// carries unbound default traffic.
var physicalInterface = sync.OnceValues(func() (string, error) {
	if name, err := defaultInterface(); err == nil && hasHardwareAddress(name) {
		return name, nil
	}
	for _, ifc := range hostwatch.Interfaces() {
		if hasHardwareAddress(ifc.Name) {
			return ifc.Name, nil
		}
	}
	return "", fmt.Errorf("no Physical Interface of this Mac with a default route was found")
})

// physicalWay returns the exit address, probe URL and resolver seen on
// this Mac's Physical Interface, skipping where none is reachable.
func physicalWay(t *testing.T) *interfaceWay {
	t.Helper()
	name, err := physicalInterface()
	if err != nil {
		t.Skipf("this Mac's Physical Interface could not be found: %v", err)
	}
	w, err := probeWay(name)
	if err != nil {
		t.Skipf("this Mac's Physical Interface %s does not reach %s: %v", name, publicProbeURL, err)
	}
	return w
}

// openWay returns the Interface the open-gate tests leave by: the active
// utun Interface carrying default traffic when one is up and reachable,
// or this Mac's Physical Interface otherwise.
func openWay(t *testing.T) *interfaceWay {
	t.Helper()
	if def, err := defaultInterface(); err == nil && strings.HasPrefix(def, "utun") {
		if w, err := probeWay(def); err == nil {
			return w
		}
	}
	return physicalWay(t)
}

func configForWay(w *interfaceWay, id string) sandbox.Config {
	cfg := newConfig(id, "Open "+id)
	cfg.Gate.Resolver = w.resolver
	cfg.Gate.ProbeURLs = append([]string(nil), w.probeURLs...)
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{{
		Name:                  w.name,
		ExpectedExitAddresses: []string{w.exit},
		StandInAddresses:      w.standIns,
	}}
	return cfg
}

// openConfig is a sandbox whose gate opens on the active Interface: a
// utun tunnel when one carries default traffic, or this Mac's Physical
// Interface otherwise.
func openConfig(t *testing.T, id string) sandbox.Config {
	t.Helper()
	return configForWay(openWay(t), id)
}

// openExitAddress is the exit address seen on openWay(t).
func openExitAddress(t *testing.T) string {
	t.Helper()
	return openWay(t).exit
}

// physicalOpenConfig is a sandbox whose gate opens specifically on this
// Mac's Physical Interface.
func physicalOpenConfig(t *testing.T, id string) sandbox.Config {
	t.Helper()
	return configForWay(physicalWay(t), id)
}

// physicalExitAddress is the exit address seen on this Mac's Physical
// Interface.
func physicalExitAddress(t *testing.T) string {
	t.Helper()
	return physicalWay(t).exit
}

// waitFor polls until ok, failing the test with what after timeout.
func waitFor(t *testing.T, timeout time.Duration, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// waitState waits for a sandbox's status to reach a state.
func waitState(t *testing.T, id string, state sandbox.State, timeout time.Duration) sandbox.Status {
	t.Helper()
	waitFor(t, timeout, fmt.Sprintf("sandbox %s to be %s (it is %+v)", id, state, updates.statusOf(id)), func() bool {
		return updates.statusOf(id).State == state
	})
	return updates.statusOf(id)
}

// How a connection attempt from a workstation ended.
const (
	// answered: the iface end sent bytes back. Something was reached.
	answered = "answered"
	// closed: the connection opened and ended without a byte.
	closed = "closed"
	// refused: the connection was reset before it opened.
	refused = "refused"
	// timedOut: nothing came back at all.
	timedOut = "timed out"
	// unresolved: the name has no address.
	unresolved = "unresolved"
)

// attemptScript connects to a host and port, sends an HTTP request line
// and waits for anything to come back.
const attemptScript = `
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((host, port), 4)
    s.settimeout(4)
    s.sendall(b"GET / HTTP/1.0\r\n\r\n")
    print("answered" if s.recv(64) else "closed")
except socket.gaierror:
    print("unresolved")
except (ConnectionRefusedError, ConnectionResetError, BrokenPipeError):
    print("refused")
except socket.timeout:
    print("timed out")
except OSError as e:
    print("refused" if e.errno in (101, 113) else "error: %s" % e)
`

// attempt tries a TCP connection from a sandbox's workstation and says
// how it ended. A test of what a sandbox cannot reach asks this, and not
// whether curl failed: curl fails just as well against a server that
// answered in a protocol it does not speak.
func attempt(t *testing.T, sandboxID, host string, port int) string {
	t.Helper()
	out, code := inSandbox(sandboxID, "python3 -c "+sandbox.ShellQuote(attemptScript)+" "+sandbox.ShellQuote(host)+" "+fmt.Sprint(port))
	result := trimmed(out)
	switch result {
	case answered, closed, refused, timedOut, unresolved:
		return result
	}
	t.Fatalf("a connection attempt to %s:%d did not run: %q (exit %d)", host, port, out, code)
	return ""
}

// attemptOpen tries attempt up to three times while a gate is expected
// to be open, absorbing a transient RTT spike or packet drop on the
// physical link. Locked-gate assertions use attempt directly.
func attemptOpen(t *testing.T, sandboxID, host string, port int) string {
	t.Helper()
	var got string
	for try := range 3 {
		got = attempt(t, sandboxID, host, port)
		if got == answered {
			return got
		}
		if try < 2 {
			time.Sleep(time.Second)
		}
	}
	return got
}

// banner is a command line that prints what a host says first to a TCP
// connection on its SSH port, or why it said nothing.
func banner(host string) string {
	return fmt.Sprintf(`python3 -c '
import socket
try:
    s = socket.create_connection(("%s", 22), 8); s.settimeout(8); print(s.recv(32))
except OSError as e:
    print("nothing:", e)
'`, host)
}

// backstopHelper returns the Backstop helper container name for this
// test orchestrator, which sits on the VM's own network: what the VM is
// is read from it, not written down here.
func backstopHelper() string { return orch.BackstopHelperContainer() }

// macAddressFromVMOnce asks Docker for the address by which the VM
// reaches this Mac. Docker tells it to a container that asks; no
// container of the app's does.
var macAddressFromVMOnce = sync.OnceValues(func() (netip.Addr, string) {
	image, code := docker("inspect", "-f", "{{.Config.Image}}", backstopHelper())
	if code != 0 {
		return netip.Addr{}, "the Backstop helper has no image: " + image
	}
	out, code := docker("run", "--rm", "--network", "none", "--add-host", "host.docker.internal:host-gateway", "--entrypoint", "getent", trimmed(image), "hosts", "host.docker.internal")
	fields := strings.Fields(out)
	if code != 0 || len(fields) == 0 {
		return netip.Addr{}, "Docker does not say how containers reach the Mac: " + out
	}
	addr, err := netip.ParseAddr(fields[0])
	if err != nil {
		return netip.Addr{}, "the VM's address for this Mac is " + fields[0]
	}
	return addr, ""
})

// macAddressFromVM is the address by which the VM reaches this Mac.
func macAddressFromVM(t *testing.T) netip.Addr {
	t.Helper()
	addr, problem := macAddressFromVMOnce()
	if problem != "" {
		t.Fatal(problem)
	}
	return addr
}

// vmAddresses are the VM's own addresses: the one on the network it
// shares with the Mac, and its side of every container bridge.
func vmAddresses(t *testing.T) []netip.Addr {
	t.Helper()
	out, code := docker("exec", backstopHelper(), "hostname", "-I")
	var addrs []netip.Addr
	for _, f := range strings.Fields(out) {
		if addr, err := netip.ParseAddr(f); err == nil && addr.Is4() {
			addrs = append(addrs, addr)
		}
	}
	if code != 0 || len(addrs) == 0 {
		t.Fatalf("the Backstop helper does not know the VM's addresses: %s", out)
	}
	return addrs
}

// macListener serves HTTP on every address this Mac has, as a dev server
// that listens too widely would: something no sandbox may reach, by
// loopback or by any other address of this Mac. It counts every
// connection that arrives, whatever is said on it.
func macListener(t *testing.T) (port int, connections func() int) {
	t.Helper()
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	var n atomic.Int64
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, "the Mac's private service")
		}),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				n.Add(1)
			}
		},
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().(*net.TCPAddr).Port, func() int { return int(n.Load()) }
}

func itoa(n int) string { return strconv.Itoa(n) }

// fetch is a curl command line for a URL, which fails where the URL's
// server did not answer with success. Sandboxes are IPv4-only, so -4
// avoids redundant AAAA lookups.
func fetch(url string) string {
	return "curl -4 -sS -f --max-time 15 " + url
}

// fetchOpen runs fetch with brief retries for transient UDP DNS drops
// when a gate is expected to be open. Locked-gate assertions use fetch
// directly.
func fetchOpen(url string) string {
	cmd := fetch(url)
	return "for i in 1 2 3; do out=$(" + cmd + " 2>/dev/null) && { printf '%s\n' \"$out\"; exit 0; }; sleep 1; done; " + cmd
}

func trimmed(s string) string { return strings.TrimSpace(s) }
