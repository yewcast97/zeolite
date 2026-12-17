package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"zeolite/internal/sandbox"
)

const (
	// mcpTimeout is how long an agent is told to wait for an MCP server,
	// where its registry has a place to say so: one call can take
	// minutes, where an agent would by itself give up after seconds.
	mcpTimeout = 65 * time.Minute
	// reportInterval is how often the workstation's status is reported.
	reportInterval = 2 * time.Second
	// restartDelay is how long a daemon that exited stays down.
	restartDelay = 2 * time.Second
)

// browserDir keeps all files written by the Web Test Browser's two
// Chromium daemons (the user's window and the agent's window) inside
// SupervisorDir so neither /workspace nor top-level /tmp is polluted.
var (
	browserDir      = filepath.Join(sandbox.SupervisorDir, "browser")
	userBrowserDir  = filepath.Join(browserDir, "user")
	agentBrowserDir = filepath.Join(browserDir, "agent")
)

func browserDirs(root string) (homeDir, tmpDir, profileDir string) {
	return filepath.Join(root, "home"), filepath.Join(root, "tmp"), filepath.Join(root, "profile")
}

func browserEnv(base []string, homeDir, tmpDir string) []string {
	env := withoutEnv(base, "HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME")
	return append(env,
		"HOME="+homeDir,
		"TMPDIR="+tmpDir,
		"XDG_CONFIG_HOME="+filepath.Join(homeDir, ".config"),
		"XDG_CACHE_HOME="+filepath.Join(homeDir, ".cache"),
	)
}

// linuxUserAgentArch maps runtime.GOARCH to the Linux CPU token Chromium
// reports in its desktop User-Agent and navigator.platform so the UA
// stays consistent with Client Hints and WebGL/container architecture.
func linuxUserAgentArch(goarch string) string {
	switch goarch {
	case "arm64":
		return "aarch64"
	default:
		return "x86_64"
	}
}

// browserUserAgent formats a standard desktop Chrome User-Agent from
// the output of `chromium --product-version` and the container's Go
// architecture so sites see Chrome with its real major version and
// matching CPU architecture instead of HeadlessChrome.
func browserUserAgent(productVersion, goarch string) string {
	major, _, _ := strings.Cut(strings.TrimSpace(productVersion), ".")
	if major == "" {
		return ""
	}
	return fmt.Sprintf("Mozilla/5.0 (X11; Linux %s) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%s.0.0.0 Safari/537.36", linuxUserAgentArch(goarch), major)
}

// chromiumUserAgent asks the installed Chromium binary for its version
// inside dir with env so it never writes outside browserDir.
func chromiumUserAgent(dir string, env []string) string {
	cmd := exec.Command("chromium", "--product-version")
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return browserUserAgent(string(out), runtime.GOARCH)
}

// browserCommand starts headless Chromium directly on a workstation
// loopback CDP port with its own profile directory. Background-networking,
// WebRTC, and DoH lockdown flags keep idle headless Chromium from sending
// unsolicited traffic.
func browserCommand(port int, profileDir, userAgent string) []string {
	portText := strconv.Itoa(port)
	cmd := []string{
		"chromium",
		"--headless=new",
		"--no-sandbox",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-default-apps",
		"--disable-sync",
		"--metrics-recording-only",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-breakpad",
		"--disable-quic",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--enforce-webrtc-ip-permission-check",
		"--disable-features=DnsOverHttpsUpgrade,AsyncDns",
		"--disable-gpu-compositing",
		"--use-gl=angle",
		"--use-angle=swiftshader",
		"--enable-unsafe-swiftshader",
		"--remote-debugging-address=127.0.0.1",
		"--remote-debugging-port=" + portText,
		"--remote-allow-origins=http://127.0.0.1:" + portText,
		"--user-data-dir=" + profileDir,
		"--window-size=1280,720",
	}
	if userAgent != "" {
		cmd = append(cmd, "--user-agent="+userAgent)
	}
	return append(cmd, "about:blank")
}

// daemon is a workstation background process and what is known of it.
type daemon struct {
	name          string
	command       []string
	dir           string
	env           []string
	readinessPort int

	mu      sync.Mutex
	process *os.Process
	lastErr string
}

// newBrowserDaemon builds a daemon specification for one window of the
// workstation's native Web Test Browser, isolating its home, temp, XDG,
// and profile paths under root.
func newBrowserDaemon(root string, port int, userAgent string) *daemon {
	homeDir, tmpDir, profileDir := browserDirs(root)
	env := browserEnv(os.Environ(), homeDir, tmpDir)
	return &daemon{
		name:          sandbox.BrowserTitle,
		command:       browserCommand(port, profileDir, userAgent),
		dir:           homeDir,
		env:           env,
		readinessPort: port,
	}
}

// browserState reports ready only once every browser daemon accepts
// connections on its loopback port, or returns the first non-ready state.
func browserState(daemons ...*daemon) sandbox.BrowserState {
	for _, d := range daemons {
		if s := d.state(); !s.Ready {
			return s
		}
	}
	return sandbox.BrowserState{Ready: true}
}

func run() error {
	if err := disableDumpable(); err != nil {
		fmt.Fprintln(os.Stderr, "supervisor:", err)
	}
	var cfg sandbox.SupervisorConfig
	if raw := os.Getenv(sandbox.SupervisorConfigEnv); raw != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return fmt.Errorf("%s is not JSON: %w", sandbox.SupervisorConfigEnv, err)
		}
	}
	userHome, userTmp, userProfile := browserDirs(userBrowserDir)
	agentHome, agentTmp, agentProfile := browserDirs(agentBrowserDir)
	for _, dir := range []string{sessionDir, userHome, userTmp, userProfile, agentHome, agentTmp, agentProfile} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	// What the supervisor was told, where its other commands find it: an
	// agent may start an MCP server with an environment of its own
	// making, which holds none of this.
	if err := writeConfig(configPath, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "supervisor:", err)
	}
	for _, err := range prepareHome(homeFiles{
		home:          sandbox.HomePath,
		ownRegistries: sandbox.SupervisorDir,
		sharedFolder:  sandbox.SharedFolderPath,
	}, self, cfg) {
		// The workstation runs all the same: a Home that is full must
		// still be entered, to make room in it.
		fmt.Fprintln(os.Stderr, "supervisor:", err)
	}

	out := json.NewEncoder(os.Stdout)
	var outMu sync.Mutex
	report := func(r sandbox.SupervisorReport) {
		outMu.Lock()
		defer outMu.Unlock()
		out.Encode(r)
	}

	calls, err := listenMCPCalls()
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 64<<10)
		for {
			n, err := calls.Read(buf)
			if err != nil {
				return
			}
			var call sandbox.MCPCall
			if json.Unmarshal(buf[:n], &call) == nil {
				report(sandbox.SupervisorReport{MCPCall: &call})
			}
		}
	}()

	// Probe Chromium's version once before starting PID 1's catch-all
	// reaper, otherwise exits.reap's Wait4(-1) can steal the child's exit
	// status from exec.Cmd.Output inside chromiumUserAgent.
	ua := chromiumUserAgent(userHome, browserEnv(os.Environ(), userHome, userTmp))
	userBrowser := newBrowserDaemon(userBrowserDir, sandbox.BrowserPort, ua)
	agentBrowser := newBrowserDaemon(agentBrowserDir, sandbox.AgentBrowserPort, ua)

	// As PID 1 the supervisor inherits every orphan in the workstation,
	// so one loop reaps all children and tells each browser daemon's
	// goroutine about its own.
	exits := newExitTable()
	go exits.reap()

	go userBrowser.keepRunning(exits)
	go agentBrowser.keepRunning(exits)

	ticker := time.NewTicker(reportInterval)
	defer ticker.Stop()
	var lastSessions []sandbox.SessionState
	for {
		status := sandbox.WorkstationStatus{
			Clock:   time.Now().Format(time.RFC3339),
			Browser: browserState(userBrowser, agentBrowser),
		}
		if sessions, err := sessionStates(); err == nil {
			lastSessions = sessions
		} else {
			fmt.Fprintln(os.Stderr, "supervisor:", err)
		}
		status.Sessions = lastSessions
		status.MemoryUsed, status.MemoryLimit = memoryIn(controlGroup)
		report(sandbox.SupervisorReport{Status: &status})
		<-ticker.C
	}
}

// keepRunning starts the daemon, and again each time it exits.
func (d *daemon) keepRunning(exits *exitTable) {
	for {
		cmd := exec.Command(d.command[0], d.command[1:]...)
		cmd.Dir = d.dir
		if len(d.env) > 0 {
			cmd.Env = d.env
		}
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		// Its own process group, so leftover children are ended before restart.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		done, err := exits.start(cmd)
		if err != nil {
			fmt.Fprintf(os.Stderr, "supervisor: starting %s: %v\n", d.name, err)
			d.set(nil, "it did not start")
		} else {
			proc := cmd.Process
			pid := proc.Pid
			d.set(proc, "")
			status := <-done
			d.set(nil, "it exited")
			fmt.Fprintf(os.Stderr, "supervisor: %s exited (%s)\n", d.name, status)
			endProcessGroup(pid)
			proc.Release()
		}
		time.Sleep(restartDelay)
	}
}

// endProcessGroup ends any surviving processes in pid's process group
// so a leftover child cannot keep the daemon's readiness port busy.
func endProcessGroup(pid int) {
	if err := syscall.Kill(-pid, syscall.SIGTERM); errors.Is(err, syscall.ESRCH) {
		return
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(-pid, 0); errors.Is(err, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	syscall.Kill(-pid, syscall.SIGKILL)
}

func (d *daemon) set(p *os.Process, err string) {
	d.mu.Lock()
	d.process, d.lastErr = p, err
	d.mu.Unlock()
}

// state is whether the daemon accepts connections on its readiness port.
func (d *daemon) state() sandbox.BrowserState {
	d.mu.Lock()
	running, lastErr := d.process != nil, d.lastErr
	d.mu.Unlock()
	var s sandbox.BrowserState
	if !running {
		s.Error = lastErr
		return s
	}
	c, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(d.readinessPort)), 500*time.Millisecond)
	if err != nil {
		s.Error = "not accepting connections yet"
		return s
	}
	c.Close()
	s.Ready = true
	return s
}

// exitTable tells whoever started a child when it exits. Children are
// reaped in one place because wait4(-1) takes any child, including the
// ones a goroutine is waiting for.
type exitTable struct {
	mu      sync.Mutex
	waiting map[int]chan string
	sig     chan os.Signal
}

func newExitTable() *exitTable {
	sig := make(chan os.Signal, 16)
	signal.Notify(sig, syscall.SIGCHLD)
	return &exitTable{waiting: map[int]chan string{}, sig: sig}
}

// start starts cmd and returns a channel that gets its exit status, or
// the start error.
func (t *exitTable) start(cmd *exec.Cmd) (<-chan string, error) {
	// Held across Start so that the reaper cannot see the exit before
	// the process is registered.
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan string, 1)
	t.waiting[cmd.Process.Pid] = done
	return done, nil
}

func (t *exitTable) drain() {
	for {
		var status syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
		if err != nil || pid <= 0 {
			break
		}
		t.mu.Lock()
		done := t.waiting[pid]
		delete(t.waiting, pid)
		t.mu.Unlock()
		if done != nil {
			if status.Signaled() {
				done <- "signal " + status.Signal().String()
			} else {
				done <- "status " + strconv.Itoa(status.ExitStatus())
			}
		}
	}
}

func (t *exitTable) reap() {
	t.drain()
	for range t.sig {
		t.drain()
	}
}

// homeFiles are the places in a sandbox's Home that the supervisor
// writes, and the ones it tidies.
type homeFiles struct {
	// home is the home of the agent's user, under which the agents keep
	// their MCP registries.
	home string
	// ownRegistries is where the registries are that the app writes
	// whole, for the agents that are sent to one by a variable.
	ownRegistries string
	// sharedFolder is where the workstation mounts a Shared Folder.
	sharedFolder string
}

// serverNames are the names of the MCP servers the sandbox has: the one
// by which an agent tells its user of its state and the one by which it
// drives the Web Test Browser, which every sandbox has; and the one by
// which an agent runs Host Tools where the sandbox is given some.
func serverNames(cfg sandbox.SupervisorConfig) []string {
	names := []string{sandbox.StateServer, sandbox.BrowserServer}
	if cfg.HostTools != nil {
		names = append(names, sandbox.HostToolServer)
	}
	return names
}

// prepareHome writes into the sandbox's Home what every start writes
// there, which is the agents' MCP registries, and returns what could not
// be written: one file's failure does not stop the next, and none stops
// the workstation. What an agent is told, it is told by MCP: no file
// that tells it is written here.
//
// Where the sandbox has no Shared Folder, it removes the empty folder
// one left behind: Docker makes the mountpoint in the Home and leaves
// it there, where it would look like a Shared Folder. A folder that
// holds anything is somebody's, and stays.
func prepareHome(f homeFiles, self string, cfg sandbox.SupervisorConfig) []error {
	errs := writeRegistries(f.home, f.ownRegistries, f.sharedFolder, self, serverNames(cfg))
	if !cfg.SharedFolder {
		// Rmdir removes an empty directory and nothing else.
		if err := syscall.Rmdir(f.sharedFolder); err != nil && !errors.Is(err, syscall.ENOENT) && !errors.Is(err, syscall.ENOTEMPTY) && !errors.Is(err, syscall.EEXIST) && !errors.Is(err, syscall.ENOTDIR) {
			errs = append(errs, fmt.Errorf("removing the empty %s: %w", f.sharedFolder, err))
		}
	}
	return errs
}

// configPath is where the supervisor keeps what it was told, for its
// other commands to read.
var configPath = filepath.Join(sandbox.SupervisorDir, "config.json")

// writeConfig keeps what the supervisor was told where its other
// commands find it.
func writeConfig(file string, cfg sandbox.SupervisorConfig) error {
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return err
	}
	return os.WriteFile(file, data, 0o600)
}

// readConfig reads what the supervisor was told.
func readConfig(file string) (sandbox.SupervisorConfig, error) {
	if err := disableDumpable(); err != nil {
		fmt.Fprintln(os.Stderr, "supervisor:", err)
	}
	var cfg sandbox.SupervisorConfig
	data, err := os.ReadFile(file)
	if err != nil {
		return cfg, fmt.Errorf("what this sandbox's supervisor was told is not there: %w", err)
	}
	return cfg, json.Unmarshal(data, &cfg)
}
