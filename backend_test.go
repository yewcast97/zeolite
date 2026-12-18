package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"zeolite/internal/hosttool"
	"zeolite/internal/orchestrator"
	"zeolite/internal/sandbox"
)

type fakeOrchestrator struct {
	mu              sync.Mutex
	orphansErr      error
	backstopErr     error
	exposed         []string
	mounted         bool
	exposedErr      error
	lastRoot        orchestrator.SharedFolderRoot
	startErrs       []error
	startHook       func(ctx context.Context, cfg sandbox.Config, opts orchestrator.StartOptions) error
	removeHomeErr   error
	terminalErr     error
	dialErr         error
	sessions        map[string]map[string]bool
	mountedFolders  map[string]bool
	sharedOf        map[string]string
	pasted          []pastedCall
	pastePath       string
	pasteErr        error
	suspendedCalls  []bool
	onSuspend       func(bool)
	orphanCalls     int
	backstopCalls   int
	exposedCalls    int
	startCalls      int
	stopCalls       []string
	removeHomeCalls []string
	closed          bool
}

func (f *fakeOrchestrator) RemoveOrphans(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.orphanCalls++
	return f.orphansErr
}

func (f *fakeOrchestrator) LoadBackstop(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backstopCalls++
	return f.backstopErr
}

func (f *fakeOrchestrator) ExposedMacFolders(_ context.Context, root orchestrator.SharedFolderRoot) ([]string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exposedCalls++
	f.lastRoot = root
	return f.exposed, f.mounted, f.exposedErr
}

func (f *fakeOrchestrator) SetSuspended(suspended bool) {
	f.mu.Lock()
	f.suspendedCalls = append(f.suspendedCalls, suspended)
	hook := f.onSuspend
	f.mu.Unlock()
	if hook != nil {
		hook(suspended)
	}
}

func (f *fakeOrchestrator) BeatNow() {}

func (f *fakeOrchestrator) Start(ctx context.Context, cfg sandbox.Config, opts orchestrator.StartOptions) error {
	f.mu.Lock()
	f.startCalls++
	hook := f.startHook
	var err error
	if len(f.startErrs) > 0 {
		err = f.startErrs[0]
		f.startErrs = f.startErrs[1:]
	}
	f.mu.Unlock()
	if hook != nil {
		return hook(ctx, cfg, opts)
	}
	return err
}

func (f *fakeOrchestrator) Stop(_ context.Context, sandboxID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stopCalls = append(f.stopCalls, sandboxID)
	return nil
}

func (f *fakeOrchestrator) HasSession(sandboxID, sessionID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessions[sandboxID][sessionID]
}

type pastedCall struct {
	sandboxID string
	ext       string
	data      []byte
}

func (f *fakeOrchestrator) SharedFolderMounted(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.mountedFolders[path]
}

func (f *fakeOrchestrator) SharedFolderOf(sandboxID string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sharedOf[sandboxID]
}

func (f *fakeOrchestrator) PasteImage(_ context.Context, sandboxID, ext string, data []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pasteErr != nil {
		return "", f.pasteErr
	}
	f.pasted = append(f.pasted, pastedCall{sandboxID: sandboxID, ext: ext, data: bytes.Clone(data)})
	if f.pastePath != "" {
		return f.pastePath, nil
	}
	return sandbox.PasteDir + "/image-1" + ext, nil
}

func (f *fakeOrchestrator) RemoveHome(_ context.Context, sandboxID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removeHomeCalls = append(f.removeHomeCalls, sandboxID)
	return f.removeHomeErr
}

func (f *fakeOrchestrator) Close(context.Context) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
}

func (f *fakeOrchestrator) OpenTerminalSession(context.Context, string, string) (*orchestrator.TerminalSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return nil, f.terminalErr
}

func (f *fakeOrchestrator) DialWorkstation(context.Context, string, int) (io.ReadWriteCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return nil, f.dialErr
}

func newTestBackend(t *testing.T, tell func(sandbox.Update)) *backend {
	t.Helper()
	root := filepath.Join(t.TempDir(), "zeolite", "shared.noindex")
	return newBackend(t.TempDir(), root, t.TempDir(), "testinstance", tell)
}

// A raised hand over a sandbox's Link is accepted only for a Terminal
// Session that the app actually opened in that sandbox.
func TestRaiseHandRequiresAnOpenSession(t *testing.T) {
	var got []sandbox.Update
	b := newTestBackend(t, func(u sandbox.Update) { got = append(got, u) })

	// Without a VM connected, hands are refused.
	if refused := b.raiseHand("s1", "sess1"); refused == "" {
		t.Error("raiseHand succeeded with no VM connected")
	}
	if len(got) != 0 {
		t.Fatalf("updates sent with no VM: %+v", got)
	}

	fake := &fakeOrchestrator{
		sessions: map[string]map[string]bool{
			"s1": {"sess1": true},
		},
	}
	b.orch = fake

	if refused := b.raiseHand("s1", "forged"); refused == "" {
		t.Error("raiseHand accepted an unknown session ID")
	}
	if refused := b.raiseHand("s2", "sess1"); refused == "" {
		t.Error("raiseHand accepted a session belonging to another sandbox")
	}
	if len(got) != 0 {
		t.Fatalf("updates sent for refused sessions: %+v", got)
	}

	if refused := b.raiseHand("s1", "sess1"); refused != "" {
		t.Errorf("raiseHand refused an open session: %q", refused)
	}
	if len(got) != 1 || got[0].SandboxID != "s1" || got[0].Hand == nil || got[0].Hand.Session != "sess1" {
		t.Errorf("updates = %+v, want one Hand for s1/sess1", got)
	}
}

// When the Mac wakes, the Host Watchdog forgets its readings strictly
// before the orchestrator resumes heartbeats; and a suspend arriving
// before the VM connects is applied once the VM connects.
func TestResumeForgetsWatchdogBeforeResumingHeartbeats(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	var order []string
	fake := &fakeOrchestrator{
		mounted: true,
		onSuspend: func(suspended bool) {
			if suspended {
				order = append(order, "suspend")
			} else {
				order = append(order, "resume")
			}
		},
	}
	b.forgetWatchdog = func() {
		order = append(order, "forget")
	}

	// Suspend before connect: stored and applied once connect succeeds.
	b.setSuspended(true)
	if len(order) != 0 {
		t.Fatalf("order before connect = %v, want empty", order)
	}
	b.openVM = func(context.Context) (vmOrchestrator, error) { return fake, nil }
	b.connect(context.Background())
	if !slices.Equal(order, []string{"suspend"}) {
		t.Fatalf("after connect with pre-connect suspend: order = %v, want [suspend]", order)
	}

	// Resume: Watchdog forgets strictly before orch.SetSuspended(false).
	order = nil
	b.setSuspended(false)
	if !slices.Equal(order, []string{"forget", "resume"}) {
		t.Errorf("resume order = %v, want [forget resume]", order)
	}

	// Suspend again: Watchdog does not forget on suspend.
	order = nil
	b.setSuspended(true)
	if !slices.Equal(order, []string{"suspend"}) {
		t.Errorf("suspend order = %v, want [suspend]", order)
	}
}

// Reconnecting on demand: starting the app before Colima is up recovers
// on Start and RemoveHome; a post-connect failure does not leave
// "The VM is not available." or double the Backstop error prefix; a VM
// restart reloads the Backstop; and a tampered Backstop is never
// silently reloaded.
func TestBackendReconnectsOnDemand(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	invalidated := 0
	b.onRuntimeChange = func() { invalidated++ }

	// 1. Launch before Colima is up.
	vmUp := false
	fake := &fakeOrchestrator{mounted: true}
	b.openVM = func(context.Context) (vmOrchestrator, error) {
		if !vmUp {
			return nil, errors.New("connection refused")
		}
		return fake, nil
	}
	b.connect(context.Background())
	if !strings.Contains(b.Runtime().Problem, "Colima profile") {
		t.Fatalf("Problem when Colima is down = %q", b.Runtime().Problem)
	}
	if b.noSharedFolder != "The VM is not available." {
		t.Errorf("noSharedFolder when VM down = %q", b.noSharedFolder)
	}

	// Colima starts afterwards: Start connects on demand and clears banner.
	vmUp = true
	cfg := sandbox.NewConfig("s0a1b2c3d4e", "Research")
	if err := b.Start(cfg); err != nil {
		t.Fatalf("Start after Colima came up: %v", err)
	}
	if b.Runtime().Problem != "" {
		t.Errorf("Problem after reconnect = %q, want empty", b.Runtime().Problem)
	}
	if fake.orphanCalls != 1 || fake.backstopCalls != 1 || fake.exposedCalls != 1 || fake.startCalls != 1 {
		t.Errorf("calls = orphans:%d backstop:%d exposed:%d start:%d", fake.orphanCalls, fake.backstopCalls, fake.exposedCalls, fake.startCalls)
	}
	if invalidated < 2 {
		t.Errorf("onRuntimeChange called %d times, want >= 2", invalidated)
	}

	// 2. RemoveHome also reconnects on demand when starting from orch == nil.
	b2 := newTestBackend(t, func(sandbox.Update) {})
	fake2 := &fakeOrchestrator{mounted: true}
	b2.openVM = func(context.Context) (vmOrchestrator, error) { return fake2, nil }
	if err := b2.RemoveHome("s0a1b2c3d4e"); err != nil {
		t.Fatalf("RemoveHome on-demand connect: %v", err)
	}
	if !slices.Equal(fake2.removeHomeCalls, []string{"s0a1b2c3d4e"}) {
		t.Errorf("removeHomeCalls = %v", fake2.removeHomeCalls)
	}

	// 3. Post-connect failure: no double "loading the backstop:" prefix,
	// and noSharedFolder does not claim "The VM is not available.".
	b3 := newTestBackend(t, func(sandbox.Update) {})
	fake3 := &fakeOrchestrator{backstopErr: errors.New("loading the backstop: nft exited 1")}
	b3.openVM = func(context.Context) (vmOrchestrator, error) { return fake3, nil }
	b3.connect(context.Background())
	if want := "Loading the Backstop failed: nft exited 1"; b3.Runtime().Problem != want {
		t.Errorf("Problem = %q, want %q", b3.Runtime().Problem, want)
	}
	if strings.Contains(b3.noSharedFolder, "not available") {
		t.Errorf("noSharedFolder after post-connect failure = %q, must not say VM is not available", b3.noSharedFolder)
	}

	// 4. VM restarted while app stayed open: Start sees Backstop missing,
	// reloads Backstop & rechecks mounts, and succeeds on retry.
	fake.startErrs = []error{errors.New("the backstop is not in place: container not running")}
	beforeBackstop, beforeExposed := fake.backstopCalls, fake.exposedCalls
	if err := b.Start(cfg); err != nil {
		t.Fatalf("Start after VM restart: %v", err)
	}
	if fake.backstopCalls != beforeBackstop+1 || fake.exposedCalls != beforeExposed+1 {
		t.Errorf("VM restart did not reload Backstop and recheck mounts: backstop %d->%d, exposed %d->%d",
			beforeBackstop, fake.backstopCalls, beforeExposed, fake.exposedCalls)
	}

	// 5. Tampered Backstop: MUST NOT reload and MUST fail.
	fake.startErrs = []error{errors.New("the backstop in the VM is not the one the app loaded")}
	beforeBackstop = fake.backstopCalls
	if err := b.Start(cfg); err == nil || !strings.Contains(err.Error(), "not the one the app loaded") {
		t.Fatalf("Start behind tampered Backstop: %v", err)
	}
	if fake.backstopCalls != beforeBackstop {
		t.Errorf("tampered Backstop was silently reloaded (%d -> %d)", beforeBackstop, fake.backstopCalls)
	}
}

// Stop cancels an in-flight Start (such as a hung image build) without
// waiting for Start's 45-minute timeout.
func TestStopCancelsInFlightStart(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	started := make(chan struct{})
	fake := &fakeOrchestrator{
		mounted: true,
		startHook: func(ctx context.Context, _ sandbox.Config, _ orchestrator.StartOptions) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		},
	}
	b.orch = fake
	b.vmReady = true
	b.noSharedFolder = ""

	cfg := sandbox.NewConfig("s0a1b2c3d4e", "Builder")
	done := make(chan error, 1)
	go func() { done <- b.Start(cfg) }()

	<-started
	b.Stop(cfg.ID)

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Start returned %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not cancel in-flight Start")
	}
	if !slices.Equal(fake.stopCalls, []string{cfg.ID}) {
		t.Errorf("stopCalls = %v, want [%s]", fake.stopCalls, cfg.ID)
	}
}

// Host Tools checks run even when cfg.SharedFolder is empty (refusing
// Host Tools without a Shared Folder instead of letting b.link panic or
// pass CWD to Seatbelt).
func TestHostToolsChecksRunWithoutSharedFolder(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	fake := &fakeOrchestrator{mounted: true}
	b.orch = fake
	b.vmReady = true
	b.noSharedFolder = ""
	b.hostTools = nil
	b.noHostTools = errors.New("sandbox-exec missing")

	cfg := sandbox.NewConfig("s0a1b2c3d4e", "Tools")
	cfg.HostTools.Enabled = true
	cfg.SharedFolder = ""
	if err := b.Start(cfg); err == nil || !strings.Contains(err.Error(), "Shared Folder") {
		t.Errorf("Start with HostTools enabled and empty SharedFolder: %v", err)
	}
	if fake.startCalls != 0 {
		t.Errorf("orch.Start was called %d times", fake.startCalls)
	}

	cfg.SharedFolder = "work"
	if err := b.Start(cfg); err == nil || !errors.Is(err, b.noHostTools) {
		t.Errorf("Start with HostTools enabled and noHostTools: %v", err)
	}
}

// RemoveHostToolScratch calls hostTools.RemoveScratch whenever
// hostTools is non-nil even if Host Tools could not be installed to run
// (so Destroy is not blocked by an install error), and returns
// noHostTools when hostTools is nil.
func TestRemoveHostToolScratchUsesToolsEvenWhenInstallFailed(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})

	// Real failed hosttool.Install (a regular file blocking the gpu
	// folder): Install returns both a usable *Tools and a non-nil error.
	blockedRoot := filepath.Join(t.TempDir(), "hosttool")
	if err := os.MkdirAll(filepath.Join(blockedRoot, "scratch", "s0a1b2c3d4e"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blockedRoot, "scratch", "s0a1b2c3d4e", "leftover"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blockedRoot, "gpu"), []byte("not a folder"), 0o600); err != nil {
		t.Fatal(err)
	}
	tools, err := hosttool.Install(blockedRoot)
	if err == nil {
		t.Fatal("hosttool.Install unexpectedly succeeded with gpu blocked by a file")
	}
	if tools == nil {
		t.Fatal("hosttool.Install returned nil *Tools on error")
	}
	b.hostTools = tools
	b.noHostTools = err

	// An existing Scratch is deleted, and a missing Scratch returns nil.
	if err := b.RemoveHostToolScratch("s0a1b2c3d4e"); err != nil {
		t.Errorf("RemoveHostToolScratch on existing Scratch after failed Install: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(blockedRoot, "scratch", "s0a1b2c3d4e")); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("Scratch still exists after RemoveHostToolScratch: %v", statErr)
	}
	if err := b.RemoveHostToolScratch("s9999999999"); err != nil {
		t.Errorf("RemoveHostToolScratch on absent Scratch after failed Install: %v", err)
	}

	b.hostTools = nil
	if err := b.RemoveHostToolScratch("s0a1b2c3d4e"); !errors.Is(err, b.noHostTools) {
		t.Errorf("RemoveHostToolScratch with hostTools == nil: %v, want %v", err, b.noHostTools)
	}
}

// On error, interface-returning backend methods return a true nil
// interface rather than a non-nil interface holding a nil pointer.
func TestBackendReturnsTrueNilInterfacesOnError(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	b.orch = &fakeOrchestrator{
		terminalErr: errors.New("exec failed"),
		dialErr:     errors.New("dial failed"),
	}
	b.vmReady = true

	conn, err := b.OpenTerminalSession("s0a1b2c3d4e", "")
	if err == nil {
		t.Fatal("OpenTerminalSession unexpectedly succeeded")
	}
	if conn != nil {
		t.Errorf("OpenTerminalSession returned non-nil interface %T on error", conn)
	}

	br, err := b.OpenBrowser("s0a1b2c3d4e")
	if err == nil {
		t.Fatal("OpenBrowser unexpectedly succeeded")
	}
	if br != nil {
		t.Errorf("OpenBrowser returned non-nil interface %T on error", br)
	}

	vp, err := b.OpenViewport("s0a1b2c3d4e", "")
	if err == nil {
		t.Fatal("OpenViewport unexpectedly succeeded")
	}
	if vp != nil {
		t.Errorf("OpenViewport returned non-nil interface %T on error", vp)
	}

	b.noCarrier = errors.New("no carrier")
	c, err := b.carry("Research")(sandbox.CarrierConfig{}, nil, nil, nil)
	if err == nil {
		t.Fatal("carry unexpectedly succeeded")
	}
	if c != nil {
		t.Errorf("carry returned non-nil interface %T on error", c)
	}
}

func TestLogNameStripsControlCharacters(t *testing.T) {
	got := logName("Research\nforged: line\r\x1b[31m\x7f")
	if strings.ContainsAny(got, "\n\r\x1b\x7f") {
		t.Errorf("logName left control characters in %q", got)
	}
	if !strings.Contains(got, "Research") {
		t.Errorf("logName damaged readable name: %q", got)
	}
}

// WorkstationStatus floods coalesce per sandbox behind one pending UI
// dispatch, while every distinct MCPCall is preserved in order and
// ordering across Status transitions is maintained.
func TestUpdateQueueCoalescesWorkstationAndPreservesMCPCalls(t *testing.T) {
	var pending []func()
	var applied []sandbox.Update
	q := newUpdateQueue(
		func(fn func()) bool {
			pending = append(pending, fn)
			return true
		},
		func(u sandbox.Update) {
			applied = append(applied, u)
		},
	)

	// Flood 500 WorkstationStatus updates across two sandboxes interleaved
	// with 5 distinct MCPCalls before the UI thread drains once.
	for i := range 250 {
		q.push(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{Clock: "t-s1-" + string(rune('a'+i%26)), MemoryUsed: uint64(i)}})
		q.push(sandbox.Update{SandboxID: "s2", Workstation: &sandbox.WorkstationStatus{Clock: "t-s2", MemoryUsed: uint64(i)}})
		if i < 5 {
			q.push(sandbox.Update{SandboxID: "s1", MCPCall: &sandbox.MCPCall{Server: "sandbox", Method: "tools/call", Summary: string(rune('0' + i))}})
		}
	}
	// A Status transition splits coalescing so a later WorkstationStatus
	// is not hoisted before the Status change.
	q.push(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	q.push(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{Clock: "after-stop", MemoryUsed: 999}})

	if len(pending) != 1 {
		t.Fatalf("dispatched %d UI callbacks for burst, want 1", len(pending))
	}
	pending[0]()

	var s1WS, s2WS, mcpSummaries []string
	var sawStopAt, sawAfterStopAt int
	for i, u := range applied {
		switch {
		case u.Workstation != nil && u.SandboxID == "s1":
			s1WS = append(s1WS, u.Workstation.Clock)
			if u.Workstation.Clock == "after-stop" {
				sawAfterStopAt = i
			}
		case u.Workstation != nil && u.SandboxID == "s2":
			s2WS = append(s2WS, u.Workstation.Clock)
		case u.MCPCall != nil:
			mcpSummaries = append(mcpSummaries, u.MCPCall.Summary)
		case u.Status != nil:
			sawStopAt = i
		}
	}
	if len(s1WS) != 2 || len(s2WS) != 1 {
		t.Errorf("WorkstationStatus counts: s1=%v (want 2), s2=%v (want 1)", s1WS, s2WS)
	}
	if !slices.Equal(mcpSummaries, []string{"0", "1", "2", "3", "4"}) {
		t.Errorf("MCPCalls = %v, want all 5 distinct calls in order", mcpSummaries)
	}
	if sawAfterStopAt <= sawStopAt {
		t.Errorf("WorkstationStatus after Status transition ran at %d before Status at %d", sawAfterStopAt, sawStopAt)
	}
}

// When ExposedMacFolders detects extra host Mac folders mounted in the
// Colima VM, prepareVM keeps vmReady=false and Start refuses to launch
// any sandbox on that VM.
func TestExposedMacFoldersBlocksSandboxStart(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	fake := &fakeOrchestrator{
		exposed: []string{"/Users/alice"},
		mounted: true,
	}
	b.openVM = func(context.Context) (vmOrchestrator, error) { return fake, nil }
	b.connect(context.Background())

	if !strings.Contains(b.Runtime().Problem, "/Users/alice") {
		t.Fatalf("Runtime().Problem = %q, want mention of /Users/alice", b.Runtime().Problem)
	}
	if b.vmReady {
		t.Fatal("vmReady is true despite exposed Mac folders")
	}
	cfg := sandbox.NewConfig("s0a1b2c3d4e", "Research")
	err := b.Start(cfg)
	if err == nil || !strings.Contains(err.Error(), "/Users/alice") {
		t.Fatalf("Start with exposed Mac folders returned %v, want error mentioning /Users/alice", err)
	}
	if fake.startCalls != 0 {
		t.Errorf("orch.Start was called %d times, want 0", fake.startCalls)
	}
}

// RemoveSharedFolder waits for an in-flight startup connect to finish
// orphan cleanup before deleting, refuses deletion if RemoveOrphans
// failed, and succeeds once a retry of RemoveOrphans clears the failure.
func TestRemoveSharedFolderWaitsForConnectAndOrphanCleanup(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	if _, err := b.folders.Prepare(); err != nil {
		t.Fatal(err)
	}
	if err := b.folders.Create("research"); err != nil {
		t.Fatal(err)
	}

	connectEntered := make(chan struct{})
	releaseConnect := make(chan struct{})
	fake := &fakeOrchestrator{
		mounted:    true,
		orphansErr: errors.New("docker rm failed"),
	}
	b.openVM = func(context.Context) (vmOrchestrator, error) {
		close(connectEntered)
		<-releaseConnect
		return fake, nil
	}

	b.beginConnect()
	go b.connect(context.Background())
	<-connectEntered

	removeDone := make(chan error, 1)
	go func() {
		removeDone <- b.RemoveSharedFolder("research")
	}()

	// Must block while startup connect is still running.
	select {
	case err := <-removeDone:
		t.Fatalf("RemoveSharedFolder returned %v before startup connect finished", err)
	case <-time.After(80 * time.Millisecond):
	}

	// Release startup connect with RemoveOrphans failing: RemoveSharedFolder
	// retries RemoveOrphans, still sees failure, and refuses to delete.
	close(releaseConnect)
	select {
	case err := <-removeDone:
		if err == nil || !strings.Contains(err.Error(), "docker rm failed") {
			t.Fatalf("RemoveSharedFolder after RemoveOrphans failure = %v, want error mentioning docker rm failed", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("RemoveSharedFolder did not return after connect finished")
	}
	names, err := b.SharedFolders()
	if err != nil || !slices.Equal(names, []string{"research"}) {
		t.Fatalf("SharedFolders after refused delete = %v (%v), want [research]", names, err)
	}

	// Once RemoveOrphans succeeds on retry, RemoveSharedFolder deletes cleanly.
	fake.mu.Lock()
	fake.orphansErr = nil
	fake.mu.Unlock()
	if err := b.RemoveSharedFolder("research"); err != nil {
		t.Fatalf("RemoveSharedFolder after RemoveOrphans recovered = %v", err)
	}
	names, err = b.SharedFolders()
	if err != nil || len(names) != 0 {
		t.Fatalf("SharedFolders after recovered delete = %v (%v), want empty", names, err)
	}
}

func TestBackendPasteImageAndFile(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	png := []byte("\x89PNG\r\n\x1a\nimage-bytes")

	// Without VM connected, PasteImage fails.
	if _, err := b.PasteImage("s1", png); err == nil {
		t.Fatal("PasteImage succeeded with no VM connected")
	}

	if _, err := b.folders.Prepare(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"research", "other"} {
		if err := b.folders.Create(name); err != nil {
			t.Fatal(err)
		}
	}
	fake := &fakeOrchestrator{
		sharedOf: map[string]string{
			"s1": b.folders.Path("research"),
		},
	}
	b.orch = fake

	// Valid raw PNG pastes into /tmp/zeolite/paste.
	got, err := b.PasteImage("s1", png)
	if err != nil {
		t.Fatalf("PasteImage: %v", err)
	}
	if got.Path != sandbox.PasteDir+"/image-1.png" || got.MIME != "image/png" || !bytes.Equal(got.Data, png) {
		t.Fatalf("PasteImage = %+v", got)
	}

	// Non-image bytes and empty bytes are rejected.
	if _, err := b.PasteImage("s1", []byte("not an image")); err == nil {
		t.Error("PasteImage accepted non-image bytes")
	}
	if _, err := b.PasteImage("s1", nil); err == nil {
		t.Error("PasteImage accepted empty bytes")
	}

	// Regular host image file with macOS Screenshot narrow no-break space stages cleanly.
	hostDir := t.TempDir()
	shot := filepath.Join(hostDir, "Screenshot 2026-12-18 at 11.46.13\u202fAM.png")
	if err := os.WriteFile(shot, png, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = b.PasteImageFile("s1", shot)
	if err != nil {
		t.Fatalf("PasteImageFile(screenshot): %v", err)
	}
	if got.Path != sandbox.PasteDir+"/image-1.png" || got.MIME != "image/png" || !bytes.Equal(got.Data, png) {
		t.Fatalf("PasteImageFile(screenshot) = %+v", got)
	}

	// Disguised non-image file with .png extension is rejected.
	fakePNG := filepath.Join(hostDir, "key.png")
	if err := os.WriteFile(fakePNG, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	callsBefore := len(fake.pasted)
	if _, err := b.PasteImageFile("s1", fakePNG); err == nil {
		t.Error("PasteImageFile accepted non-image bytes disguised as .png")
	}
	if len(fake.pasted) != callsBefore {
		t.Error("disguised non-image reached orchestrator.PasteImage")
	}

	// FIFO named pipe.png does not block and is rejected.
	fifo := filepath.Join(hostDir, "pipe.png")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := b.PasteImageFile("s1", fifo); err == nil {
		t.Error("PasteImageFile accepted FIFO")
	}

	// File inside the sandbox's own mounted Shared Folder maps by text without reading disk.
	inMounted := filepath.Join(b.folders.Path("research"), "sub", "never-read.png")
	got, err = b.PasteImageFile("s1", inMounted)
	if err != nil {
		t.Fatalf("PasteImageFile(own Shared Folder): %v", err)
	}
	if got.Path != sandbox.SharedFolderPath+"/sub/never-read.png" || got.MIME != "" || len(got.Data) != 0 {
		t.Fatalf("mapped Shared Folder image = %+v", got)
	}
	if len(fake.pasted) != callsBefore {
		t.Error("own Shared Folder file was unnecessarily staged via PasteImage")
	}

	// File inside another Shared Folder is refused without reading disk.
	inOther := filepath.Join(b.folders.Path("other"), "secret.png")
	if err := os.WriteFile(inOther, png, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(inOther, 0o600) })
	if _, err := b.PasteImageFile("s1", inOther); err == nil {
		t.Error("PasteImageFile accepted file in another Shared Folder")
	}

	// Symlink outside Shared Folders' root pointing into another Shared Folder is refused without reading.
	linkToOther := filepath.Join(hostDir, "sneaky.png")
	if err := os.Symlink(inOther, linkToOther); err != nil {
		t.Fatal(err)
	}
	if _, err := b.PasteImageFile("s1", linkToOther); err == nil {
		t.Error("PasteImageFile followed symlink into another Shared Folder")
	}

	// Symlink outside Shared Folders' root pointing into own mounted Shared Folder maps without reading.
	inMountedReal := filepath.Join(b.folders.Path("research"), "unreadable.png")
	if err := os.WriteFile(inMountedReal, png, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(inMountedReal, 0o600) })
	linkToOwn := filepath.Join(hostDir, "alias.png")
	if err := os.Symlink(inMountedReal, linkToOwn); err != nil {
		t.Fatal(err)
	}
	got, err = b.PasteImageFile("s1", linkToOwn)
	if err != nil {
		t.Fatalf("PasteImageFile(symlink to own Shared Folder): %v", err)
	}
	if got.Path != sandbox.SharedFolderPath+"/unreadable.png" || len(got.Data) != 0 {
		t.Fatalf("symlink to own Shared Folder = %+v", got)
	}
}
