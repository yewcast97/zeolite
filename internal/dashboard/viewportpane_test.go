package dashboard

import (
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
	"zeolite/internal/viewport"
)

// browsing is a harness whose first sandbox, Research, runs with the Web Test
// Browser ready, which lists the Browser Tabs given, in a window of a size.
func browsing(t *testing.T, width, height int, tabs ...viewport.BrowserTab) (*harness, *sandboxView) {
	t.Helper()
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg, gated("s2", "Unready")})
	h.tt.Resize(float32(width), float32(height))
	h.backend.browse(tabs...)
	v := h.d.view("s1")
	v.running = cfg
	h.runs("s1")
	h.ready("s1")
	return h, v
}

var (
	homeTab = viewport.BrowserTab{ID: "t1", Title: "Example Domain", Address: "https://example.com/"}
	docsTab = viewport.BrowserTab{ID: "t2", Title: "Docs", Address: "https://example.org/docs"}
)

func chanClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

// Forking a Pane via Add Pane Beside or Add Pane Below passes the source
// Pane's live session ID so the new login shell inherits its working
// directory. Initial Pane, New Session (after shell exits), and Hide start
// fresh with an empty source session ID.
func TestForkPaneInheritsSourceSessionWorkingDirectory(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.tt.Resize(1280, 900)
	h.runs("s1")
	v := h.d.view("s1")

	first := h.connOf("s1", 0)
	if first.from != "" {
		t.Fatalf("initial session got from=%q, want empty", first.from)
	}

	// Fork beside Pane 1 -> inherits first.id.
	h.click(beside(0))
	h.settle("Pane 2 shell", func() bool { return len(v.panes) == 2 && v.panes[1].session != nil })
	second := h.connOf("s1", 1)
	if second.from != first.id {
		t.Fatalf("Add Pane Beside got from=%q, want %q", second.from, first.id)
	}

	// Fork below Pane 2 -> inherits second.id.
	h.click(below(1))
	h.settle("Pane 3 shell", func() bool { return len(v.panes) == 3 && v.panes[2].session != nil })
	third := h.connOf("s1", 2)
	if third.from != second.id {
		t.Fatalf("Add Pane Below got from=%q, want %q", third.from, second.id)
	}

	// Hide an Agent Session in Pane 1 -> replacement shell starts fresh (from == "").
	h.agentIn("s1", "claude", "", "")
	h.click("Hide the session of Pane 1")
	h.settle("replacement shell after Hide", func() bool {
		return v.panes[0].session != nil && v.panes[0].session.id != first.id
	})
	afterHide := h.connOf("s1", 0)
	if afterHide.from != "" {
		t.Fatalf("Hide replacement shell got from=%q, want empty", afterHide.from)
	}

	// Forking a Pane whose shell exited starts fresh (from == ""), and New Session does too.
	third.shell.Close()
	h.settle("Pane 3 shell exits", func() bool { return v.panes[2].session == nil })
	h.click(beside(2))
	h.settle("Pane 4 shell forked from exited Pane 3", func() bool { return len(v.panes) == 4 && v.panes[3].session != nil })
	if fourth := h.connOf("s1", 3); fourth.from != "" {
		t.Fatalf("fork from exited Pane got from=%q, want empty", fourth.from)
	}
	h.click("New Session in Pane 3")
	h.settle("New Session in Pane 3", func() bool { return v.panes[2].session != nil })
	if fresh := h.connOf("s1", 2); fresh.from != "" {
		t.Fatalf("New Session got from=%q, want empty", fresh.from)
	}
}

// The Header browser button opens the app's single standalone Viewport window,
// leaves all Terminal Sessions untouched, focuses the existing window on
// repeat clicks, and closing the window stops connections while leaving
// Chromium's Browser Tabs open.
func TestHeaderBrowserOpensSingleStandaloneWindowAndKeepsTerminalSessions(t *testing.T) {
	h, v := browsing(t, 1280, 900, homeTab)
	shell := h.connOf("s1", 0)

	if _, inPane := h.tt.Find("Show Web Test Browser in Pane 1"); inPane {
		t.Fatalf("Pane 1 strip should not have a browser button")
	}

	vw := h.showBrowser()
	h.settle("Viewport first frame", func() bool {
		return vw.bitmap.Peek() != nil && vw.address.Peek() == homeTab.Address
	})
	if h.vpOpens != 1 || h.vpWin.title != "Research — Web Test Browser" {
		t.Fatalf("vpOpens=%d title=%q", h.vpOpens, h.vpWin.title)
	}
	if !h.vpTT.HasText("Research") || !h.vpTT.HasText("Web Test Browser") {
		t.Errorf("Viewport title bar missing sandbox/browser names: %q", h.vpTT.Texts())
	}
	// Terminal session stays alive and undivided.
	if _, over := shell.state(); over || len(v.panes) != 1 || v.panes[0].session == nil {
		t.Fatalf("opening standalone Viewport disturbed Terminal Session: over=%v panes=%d", over, len(v.panes))
	}

	// Clicking Header button again focuses the same window instead of opening a second.
	prevFocused := h.vpWin.focused
	h.click(showBrowserLabel)
	h.settle("frame after repeat click", func() bool { return true })
	if h.vpOpens != 1 || h.d.viewport != vw || h.vpWin.focused != prevFocused+1 {
		t.Fatalf("repeat click: vpOpens=%d focused=%d (was %d)", h.vpOpens, h.vpWin.focused, prevFocused)
	}

	// Closing the Viewport window closes BrowserConn and ViewportStream,
	// without closing any Browser Tab in Chromium.
	bc := h.backend.openedBrowsers()[0]
	stream := h.backend.opens()[0]
	h.vpClose()
	h.settle("Viewport window and connections closed", func() bool {
		return h.d.viewport == nil && chanClosed(bc.closed) && chanClosed(stream.closed)
	})
	if got := h.backend.closedTabIDs(); len(got) != 0 {
		t.Fatalf("closing Viewport window closed Browser Tabs %q", got)
	}
	h.backend.mu.Lock()
	tabCount := len(h.backend.browserTabs)
	h.backend.mu.Unlock()
	if tabCount != 1 {
		t.Fatalf("browser tabs = %d, want 1 preserved", tabCount)
	}

	// Reopening opens a fresh window and picks up the preserved Browser Tab.
	vw2 := h.showBrowser()
	h.settle("reopened Viewport shows preserved tab", func() bool {
		return vw2.bitmap.Peek() != nil && vw2.tab == homeTab.ID
	})
	if h.vpOpens != 2 {
		t.Fatalf("vpOpens=%d, want 2", h.vpOpens)
	}
}

// The single open Viewport window follows d.selected across sandboxes, ignores
// Shared Folder rows, stops connections on stopped or unready sandboxes,
// and closes when the currently followed running sandbox stops.
func TestViewportWindowFollowsSelectedSandbox(t *testing.T) {
	s1 := gated("s1", "Alpha")
	s2 := gated("s2", "Beta")
	s3 := gated("s3", "Gamma")
	s4 := gated("s4", "Unready")

	h := newHarness(t, []sandbox.Config{s1, s2, s3, s4})
	h.backend.folders = []string{"shared"}
	h.backend.browseFor("s1", viewport.BrowserTab{ID: "a1", Title: "Alpha Home", Address: "https://alpha.example/"})
	h.backend.browseFor("s2", viewport.BrowserTab{ID: "b1", Title: "Beta Home", Address: "https://beta.example/"})
	h.backend.browseFor("s3", viewport.BrowserTab{ID: "g1", Title: "Gamma Home", Address: "https://gamma.example/"})
	h.d.view("s1").running = s1
	h.d.view("s2").running = s2
	h.d.view("s3").running = s3
	h.runs("s1", "s2", "s4")
	h.ready("s1")
	h.ready("s2")
	h.d.listSharedFolders()
	h.settle("Shared Folders listed", func() bool { return len(h.d.folders) == 1 })

	// Open on s1 (Alpha).
	vw := h.showBrowser()
	h.settle("Alpha loaded", func() bool {
		return vw.sandboxID == "s1" && vw.bitmap.Peek() != nil && vw.address.Peek() == "https://alpha.example/"
	})
	bcAlpha := h.backend.openedBrowsers()[0]
	stAlpha := h.backend.opens()[0]

	// Selecting a Shared Folder row keeps Alpha connected and displayed.
	h.d.selected.Set(sharedFolderKey("shared"))
	h.settle("Shared Folder selected", func() bool { return h.d.selected.Peek() == sharedFolderKey("shared") })
	if vw.sandboxID != "s1" || chanClosed(bcAlpha.closed) || chanClosed(stAlpha.closed) {
		t.Fatalf("selecting Shared Folder switched or closed Viewport: id=%q bcClosed=%v stClosed=%v", vw.sandboxID, chanClosed(bcAlpha.closed), chanClosed(stAlpha.closed))
	}

	// Selecting running s2 (Beta) closes Alpha's connections and connects Beta.
	h.d.selected.Set("s2")
	h.settle("Viewport switched to Beta", func() bool {
		return vw.sandboxID == "s2" && vw.bitmap.Peek() != nil && vw.address.Peek() == "https://beta.example/" &&
			chanClosed(bcAlpha.closed) && chanClosed(stAlpha.closed)
	})
	if h.vpOpens != 1 || h.vpWin.title != "Beta — Web Test Browser" {
		t.Fatalf("after switching to Beta: vpOpens=%d title=%q", h.vpOpens, h.vpWin.title)
	}
	bcBeta := h.backend.openedBrowsers()[1]
	stBeta := h.backend.opens()[1]

	// Selecting stopped s3 (Gamma) keeps the window open, closes Beta's connections,
	// and shows "Gamma is not running".
	h.d.selected.Set("s3")
	h.settle("Viewport shows Gamma stopped", func() bool {
		return h.d.viewport == vw && vw.sandboxID == "s3" && h.vpTT.HasText("Gamma is not running") &&
			chanClosed(bcBeta.closed) && chanClosed(stBeta.closed)
	})
	if h.vpWin.title != "Gamma — Web Test Browser" {
		t.Fatalf("Gamma title = %q", h.vpWin.title)
	}
	// Stopping Alpha while viewing Gamma must NOT close the Viewport window.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	h.settle("Alpha stopped in background", func() bool { return true })
	if h.d.viewport != vw {
		t.Fatal("stopping an unfollowed sandbox closed the Viewport window")
	}

	// Starting Gamma shows "Waiting for Web Test Browser to be ready…", then connects once ready.
	h.runs("s3")
	h.settle("Gamma waiting for browser", func() bool {
		return vw.isRunning && h.vpTT.HasText("Waiting for Web Test Browser to be ready…")
	})
	h.ready("s3")
	h.settle("Gamma connected", func() bool {
		return vw.bitmap.Peek() != nil && vw.address.Peek() == "https://gamma.example/"
	})
	bcGamma := h.backend.openedBrowsers()[2]

	// Selecting running s4 (Unready, whose browser is not ready yet) closes
	// Gamma's connections and waits without opening a browser connection.
	browsersBefore := len(h.backend.openedBrowsers())
	h.d.selected.Set("s4")
	h.settle("Unready waits for browser", func() bool {
		return vw.sandboxID == "s4" && h.vpTT.HasText("Waiting for Web Test Browser to be ready…") && chanClosed(bcGamma.closed)
	})
	if len(h.backend.openedBrowsers()) != browsersBefore {
		t.Fatalf("opened a browser connection for unready sandbox")
	}
	if h.vpWin.title != "Unready — Web Test Browser" {
		t.Fatalf("Unready title = %q, want Unready — Web Test Browser", h.vpWin.title)
	}

	// Stopping Unready (which was running while followed) closes the Viewport window.
	h.d.Apply(sandbox.Update{SandboxID: "s4", Status: &sandbox.Status{State: sandbox.StateStopped}})
	h.settle("Viewport closed on Unready stop", func() bool { return h.d.viewport == nil })
}

// The Header browser button is dimmed with a reason when the daemon is not
// ready or memory is at/above 85%, and stays enabled while the standalone
// Viewport window already shows that sandbox.
func TestHeaderBrowserControlIsDimmedAndSaysWhy(t *testing.T) {
	// Boundary arithmetic check for nearlyFull.
	for _, tc := range []struct {
		used, limit uint64
		want        bool
	}{
		{0, 0, false},
		{84, 100, false},
		{85, 100, true},
		{849, 1000, false},
		{850, 1000, true},
		{math.MaxUint64/100*85 + (math.MaxUint64%100*85+99)/100, math.MaxUint64, true},
	} {
		if got := nearlyFull(tc.used, tc.limit); got != tc.want {
			t.Errorf("nearlyFull(%d, %d) = %v, want %v", tc.used, tc.limit, got, tc.want)
		}
	}

	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.tt.Resize(1280, 900)
	h.backend.browse(homeTab)
	h.d.view("s1").running = cfg
	h.runs("s1")

	// 1. Browser not ready.
	if told := h.told(showBrowserLabel); !strings.Contains(told, "Web Test Browser is not ready yet") {
		t.Errorf("not ready tooltip = %q", told)
	}
	h.click(showBrowserLabel)
	h.settle("no Viewport when not ready", func() bool { return true })
	if h.d.viewport != nil {
		t.Fatal("opened Viewport while browser was not ready")
	}

	// 2. Ready, but memory at 85%.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{
		Browser:     sandbox.BrowserState{Ready: true},
		MemoryUsed:  85 << 20,
		MemoryLimit: 100 << 20,
	}})
	h.settle("memory status applied", func() bool { return true })
	if told := h.told(showBrowserLabel); !strings.Contains(told, memoryIsFull) {
		t.Errorf("memory full tooltip = %q", told)
	}
	h.click(showBrowserLabel)
	h.settle("no Viewport when memory full", func() bool { return true })
	if h.d.viewport != nil {
		t.Fatal("opened Viewport while memory was at 85%")
	}

	// 3. Memory drops below 85% -> opens cleanly.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{
		Browser:     sandbox.BrowserState{Ready: true},
		MemoryUsed:  84 << 20,
		MemoryLimit: 100 << 20,
	}})
	h.settle("memory under threshold", func() bool { return true })
	vw := h.showBrowser()
	h.settle("Viewport open", func() bool { return vw.bitmap.Peek() != nil })

	// 4. Memory spikes to 95% while already showing s1 -> button stays enabled to focus window.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{
		Browser:     sandbox.BrowserState{Ready: true},
		MemoryUsed:  95 << 20,
		MemoryLimit: 100 << 20,
	}})
	h.settle("high memory applied", func() bool { return true })
	if why := h.d.view("s1").cannotShowBrowser(); why != "" {
		t.Errorf("button disabled while already showing s1: %q", why)
	}
	prev := h.vpWin.focused
	h.click(showBrowserLabel)
	if h.vpWin.focused != prev+1 {
		t.Errorf("clicking Header button while showing s1 did not focus window")
	}
}

// Initial open fronts the tab for single-window Chromium; if an external agent
// later moves another tab in front, BehindChanged surfaces behindSays without
// auto-fronting, and a click on the frames fronts it without passing the click
// into the page.
func TestAViewportSaysThatItsBrowserTabIsBehind(t *testing.T) {
	h, _ := browsing(t, 1280, 900, homeTab)
	vw := h.showBrowser()
	h.settle("the browser", func() bool { return vw.bitmap.Peek() != nil && vw.stream != nil })
	stream := h.backend.opens()[0]
	h.settle("initial front", func() bool { return stream.sawInput("front") })
	if h.vpTT.HasText(behindSays) {
		t.Fatalf("a Browser Tab in front says behind: %q", h.vpTT.Texts())
	}

	inputsBeforeBehind := len(stream.inputsSince(0))
	h.backend.putBehind("t1", true)
	h.settle("the Viewport to say that its Browser Tab is behind", func() bool { return h.vpTT.HasText(behindSays) })
	if slices.Contains(stream.inputsSince(inputsBeforeBehind), "front") {
		t.Fatalf("Viewport auto-fronted a tab pushed behind externally")
	}

	// A press on its frames brings it forward, and the page gets none of that press.
	inputs := len(stream.inputsSince(0))
	box, _ := h.vpTT.Find(viewportLabel)
	h.vpTT.ClickAt(ui.Point{X: box.X + box.W/2, Y: box.Y + box.H/2})
	h.settle("the Browser Tab to be brought forward", func() bool {
		return slices.Contains(stream.inputsSince(inputs), "front") && !h.vpTT.HasText(behindSays)
	})
	for _, input := range stream.inputsSince(inputs) {
		if strings.HasPrefix(input, "mousePressed") || strings.HasPrefix(input, "mouseReleased") {
			t.Errorf("the click that brought the Browser Tab forward reached its page: %q", stream.inputsSince(inputs))
		}
	}
	asked := stream.timesAsked()
	h.settle("frames again", func() bool { return stream.timesAsked() >= asked+3 })
	// In front, a press reaches the page.
	h.vpTT.ClickAt(ui.Point{X: box.X + box.W/2, Y: box.Y + box.H/2})
	h.settle("a press to reach the page", func() bool {
		return slices.ContainsFunc(stream.inputsSince(inputs), func(in string) bool { return strings.HasPrefix(in, "mousePressed") })
	})
}

func TestAnInactiveTabCanBeBroughtForwardBeforeItsFirstFrame(t *testing.T) {
	h, _ := browsing(t, 1280, 900, homeTab)
	h.backend.mu.Lock()
	h.backend.ignoreFront = 1
	h.backend.mu.Unlock()
	h.backend.putBehind(homeTab.ID, true)
	vw := h.showBrowser()
	h.settle("the inactive tab notice", func() bool { return h.vpTT.HasText(behindSays) })
	if vw.bitmap.Peek() != nil {
		t.Fatal("the inactive tab produced a frame")
	}
	box, ok := h.vpTT.Find(viewportLabel)
	if !ok {
		t.Fatal("the inactive tab has no click target")
	}
	h.vpTT.ClickAt(ui.Point{X: box.X + box.W/2, Y: box.Y + box.H/2})
	h.settle("the tab's first frame", func() bool { return vw.bitmap.Peek() != nil && !h.vpTT.HasText(behindSays) })
}

// OpenBrowser errors surface inside the Viewport window so it never stays stuck
// on "Connecting to…", and Try Again recovers once OpenBrowser succeeds.
func TestBrowserListingErrorShowsInViewportAndRecovers(t *testing.T) {
	h, _ := browsing(t, 1280, 900, homeTab)
	h.backend.mu.Lock()
	h.backend.tabsErr = errors.New("browser port closed")
	h.backend.mu.Unlock()
	vw := h.showBrowser()
	h.settle("the listing error to appear", func() bool {
		return h.vpTT.HasText("Could not list Browser Tabs: browser port closed") && h.vpTT.HasText("Try Again")
	})
	h.backend.mu.Lock()
	h.backend.tabsErr = nil
	h.backend.mu.Unlock()
	h.vpClick("Try Again")
	h.settle("the Viewport to recover after Try Again", func() bool {
		return vw.bitmap.Peek() != nil && vw.tab == homeTab.ID && vw.err == ""
	})
}

// Command-clicking a web link copies it without opening the Viewport window or
// mutating the pane tree when the browser daemon is not ready or memory ≥ 85%.
func TestOpenLinkFallsBackToClipboardWhenBrowserUnavailableOrMemoryFull(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.tt.Resize(1280, 900)
	h.backend.browse(homeTab)
	v := h.d.view("s1")
	v.running = cfg
	h.runs("s1")

	const link = "https://example.com/sign-in"
	// Browser not ready yet: copy link, keep single pane, no Viewport window.
	h.tt.SetClipboard("")
	v.panes[0].session.openLink(link)
	h.settle("frame after copy", func() bool { return true })
	if len(v.panes) != 1 || h.d.viewport != nil || h.tt.Clipboard() != link || len(h.backend.linksOpened()) != 0 {
		t.Fatalf("while browser not ready: panes=%d vp=%v clip=%q links=%v", len(v.panes), h.d.viewport, h.tt.Clipboard(), h.backend.linksOpened())
	}

	// Browser ready, memory at 85%: copy link, keep single pane, no Viewport window.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{
		Browser:     sandbox.BrowserState{Ready: true},
		MemoryUsed:  85 << 20,
		MemoryLimit: 100 << 20,
	}})
	h.settle("memory status applied", func() bool { return true })
	h.tt.SetClipboard("")
	v.panes[0].session.openLink(link)
	h.settle("frame after copy", func() bool { return true })
	if len(v.panes) != 1 || h.d.viewport != nil || h.tt.Clipboard() != link || len(h.backend.linksOpened()) != 0 {
		t.Fatalf("while memory nearly full: panes=%d vp=%v clip=%q links=%v", len(v.panes), h.d.viewport, h.tt.Clipboard(), h.backend.linksOpened())
	}
}

// Closing the Viewport window runs stream.Close() and browser.Close() off the
// main thread, and canceled in-flight OpenViewport/OpenBrowser calls close
// their returned connections off-thread even when Update never runs.
func TestViewportCloseRunsOffTheMainThreadAndClosesCanceledOpens(t *testing.T) {
	unblockClose := make(chan struct{})
	closeEntered := make(chan struct{})
	openStarted := make(chan struct{})
	releaseOpen := make(chan struct{})
	var canceledStream *blockingCloseStream
	var mu sync.Mutex
	var openCount int

	cfg := gated("s1", "Research")
	base := &fakeBackend{
		runtime:     Runtime{SharedFolderRoot: "/Users/Shared/zeolite/shared.noindex"},
		browserTabs: []viewport.BrowserTab{homeTab},
	}
	b := &viewportHookBackend{
		fakeBackend: base,
		openViewport: func(id, tab string) (ViewportStream, error) {
			mu.Lock()
			openCount++
			n := openCount
			mu.Unlock()
			s := &blockingCloseStream{
				fakeStream: &fakeStream{
					sandboxID: id,
					closed:    make(chan struct{}),
					behindCh:  make(chan struct{}, 1),
					tab:       homeTab.ID,
					backend:   base,
				},
			}
			if n == 1 {
				s.onClose = func() {
					close(closeEntered)
					<-unblockClose
				}
				return s, nil
			}
			close(openStarted)
			<-releaseOpen
			mu.Lock()
			canceledStream = s
			mu.Unlock()
			return s, nil
		},
	}

	queue := make(chan func(), 256)
	d := New(b, []sandbox.Config{cfg}, func(fn func()) { queue <- fn }, func(int, int) {})
	var vpTT *ui.Tester
	d.SetViewportOpener(func(title string, view func(), onClosed func()) ViewportWindow {
		w := &simpleViewportWindow{queue: queue, done: make(chan struct{}), onClosed: onClosed}
		queue <- func() { vpTT = ui.NewTester(view, DefaultViewportWidth, DefaultViewportHeight) }
		return w
	})
	tt := ui.NewTester(d.View, 1280, 900)
	drain := func() {
		for {
			select {
			case fn := <-queue:
				fn()
			default:
				tt.Frame()
				if vpTT != nil {
					vpTT.Frame()
				}
				return
			}
		}
	}
	v := d.view("s1")
	v.running = cfg
	d.Apply(sandbox.Update{SandboxID: "s1", Status: &open})
	d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{Browser: sandbox.BrowserState{Ready: true}}})
	drain()

	// 1. Open Viewport whose stream.Close blocks; closeStream() returns immediately.
	d.openViewport("s1", "")
	deadline := time.Now().Add(3 * time.Second)
	for (d.viewport == nil || d.viewport.stream == nil) && time.Now().Before(deadline) {
		drain()
		time.Sleep(5 * time.Millisecond)
	}
	if d.viewport == nil || d.viewport.stream == nil {
		t.Fatal("first Viewport Stream never opened")
	}
	vw := d.viewport
	doneClose := make(chan struct{})
	go func() {
		vw.closeStream()
		close(doneClose)
	}()
	select {
	case <-doneClose:
	case <-time.After(time.Second):
		t.Fatal("vw.closeStream() blocked waiting for stream.Close()")
	}
	select {
	case <-closeEntered:
	case <-time.After(time.Second):
		t.Fatal("stream.Close() was not started off-thread")
	}
	close(unblockClose)

	// 2. Start a second OpenViewport, cancel BEFORE it returns, and do NOT drain
	// queue: the stream must still be closed off-thread.
	vw.tab = homeTab.ID
	vw.openStream()
	<-openStarted
	vw.closeStream()
	close(releaseOpen)
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		cs := canceledStream
		mu.Unlock()
		if cs != nil && chanClosed(cs.closed) {
			d.Close()
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	d.Close()
	t.Fatal("canceled OpenViewport stream was not closed off-thread without Update")
}

type simpleViewportWindow struct {
	queue    chan func()
	done     chan struct{}
	once     sync.Once
	onClosed func()
}

func (w *simpleViewportWindow) Update(fn func()) {
	select {
	case w.queue <- fn:
	case <-w.done:
	}
}
func (w *simpleViewportWindow) SetTitle(string) {}
func (w *simpleViewportWindow) Focus()          {}
func (w *simpleViewportWindow) Close() {
	closedNow := false
	w.once.Do(func() {
		closedNow = true
		close(w.done)
	})
	if closedNow && w.onClosed != nil {
		w.onClosed()
	}
}

type blockingCloseStream struct {
	*fakeStream
	onClose func()
}

func (s *blockingCloseStream) Close() error {
	if s.onClose != nil {
		s.onClose()
	}
	return s.fakeStream.Close()
}

type viewportHookBackend struct {
	*fakeBackend
	openViewport func(string, string) (ViewportStream, error)
}

func (b *viewportHookBackend) OpenViewport(id, tab string) (ViewportStream, error) {
	if b.openViewport != nil {
		return b.openViewport(id, tab)
	}
	return b.fakeBackend.OpenViewport(id, tab)
}

// Resizing the standalone Viewport window sends debounced stream.Resize calls
// matching the frames box, and bursts of pointer moves coalesce in place while
// staying strictly ordered around pointer presses and releases.
func TestViewportResponsiveResizeAndPointerMoveCoalescing(t *testing.T) {
	h, _ := browsing(t, 1280, 900, homeTab)
	vw := h.showBrowser()
	h.settle("initial frame and resize", func() bool {
		opens := h.backend.opens()
		return vw.bitmap.Peek() != nil && len(opens) == 1 && len(opens[0].resizeCalls()) >= 1
	})
	stream := h.backend.opens()[0]
	beforeResizes := len(stream.resizeCalls())
	h.vpTT.Resize(960, 640)
	h.settle("debounced Resize after window resize", func() bool {
		calls := stream.resizeCalls()
		return len(calls) > beforeResizes && calls[len(calls)-1][0] == 960
	})
	last := stream.resizeCalls()[len(stream.resizeCalls())-1]
	if last[1] >= 640 || last[1] < viewport.MinFrameHeight {
		t.Errorf("resized frame height = %d, want between %d and 640 (minus chrome)", last[1], viewport.MinFrameHeight)
	}

	// Exercise pointer-move coalescing while the input worker is paused behind
	// a barrier event: M1..M5 -> press -> M6..M9 -> release must execute as
	// M5 -> press -> M9 -> release.
	gate := make(chan struct{})
	entered := make(chan struct{})
	from := len(stream.inputsSince(0))
	vw.send(func() {
		close(entered)
		<-gate
	})
	<-entered
	for i := 1; i <= 5; i++ {
		vw.queueMove(queuedMove{stream: stream, x: float64(i * 10), y: 20})
	}
	vw.send(func() { stream.Pointer(viewport.PointerPressed, 50, 20, 0, 1, 0) })
	for i := 6; i <= 9; i++ {
		vw.queueMove(queuedMove{stream: stream, x: float64(i * 10), y: 40})
	}
	vw.send(func() { stream.Pointer(viewport.PointerReleased, 90, 40, 0, 1, 0) })
	close(gate)

	want := []string{
		"mouseMoved 50 20",
		"mousePressed 50 20",
		"mouseMoved 90 40",
		"mouseReleased 90 40",
	}
	h.settle("coalesced pointer events delivered in order", func() bool {
		return len(stream.inputsSince(from)) >= len(want)
	})
	if got := stream.inputsSince(from); !slices.Equal(got, want) {
		t.Fatalf("coalesced pointer sequence = %q, want %q", got, want)
	}
}

// When the Viewport window loses focus, the stream loop waits for
// inactiveFrameInterval and wakes promptly when WindowActive returns to true.
func TestViewportFramePacingDistinguishesActiveAndInactiveWindow(t *testing.T) {
	prevActive, prevInactive := activeFrameInterval, inactiveFrameInterval
	activeFrameInterval = 0
	inactiveFrameInterval = 2 * time.Second
	t.Cleanup(func() {
		activeFrameInterval = prevActive
		inactiveFrameInterval = prevInactive
	})

	h, _ := browsing(t, 1280, 900, homeTab)
	vw := h.showBrowser()
	h.settle("first frame", func() bool { return vw.bitmap.Peek() != nil && vw.stream != nil })
	stream := h.backend.opens()[0]
	if !vw.active.Load() {
		t.Fatal("expected Viewport window to start active")
	}
	// Active window streams rapidly.
	startAsked := stream.timesAsked()
	h.settle("active frames stream quickly", func() bool { return stream.timesAsked() >= startAsked+5 })

	// Unfocused window throttles frame requests until inactiveFrameInterval elapses.
	h.vpTT.SetWindowActive(false)
	h.settle("inactive flag updated", func() bool { return !vw.active.Load() })
	// Pump one tick so any in-flight frame enters paceNextFrame under inactive state.
	time.Sleep(15 * time.Millisecond)
	h.vpTT.Frame()
	asked := stream.timesAsked()
	for range 10 {
		h.settle("pump inactive frame", func() bool { return true })
		time.Sleep(10 * time.Millisecond)
	}
	if after := stream.timesAsked(); after > asked+2 {
		t.Fatalf("inactive Viewport requested %d extra frames during 100ms (from %d to %d)", after-asked, asked, after)
	}

	// Refocusing wakes paceNextFrame immediately, well before the 2s interval.
	wokeAt := time.Now()
	h.vpTT.SetWindowActive(true)
	h.settle("frames resume promptly on activation", func() bool {
		return vw.active.Load() && stream.timesAsked() >= asked+5
	})
	if elapsed := time.Since(wokeAt); elapsed >= time.Second {
		t.Fatalf("frames took %v to resume after activation, want < 1s", elapsed)
	}
}

// Switching the standalone Viewport window to another sandbox remounts the
// body under a fresh key so Address Bar undo history never crosses sandboxes.
func TestViewportAddressUndoDoesNotCrossSandboxes(t *testing.T) {
	s1 := gated("s1", "Alpha")
	s2 := gated("s2", "Beta")
	h := newHarness(t, []sandbox.Config{s1, s2})
	h.backend.browseFor("s1", homeTab)
	h.backend.browseFor("s2", docsTab)
	h.d.view("s1").running = s1
	h.d.view("s2").running = s2
	h.runs("s1", "s2")
	h.ready("s1")
	h.ready("s2")

	vw := h.showBrowser()
	h.settle("Alpha Address Bar loaded", func() bool {
		return vw.bitmap.Peek() != nil && vw.address.Peek() == homeTab.Address
	})
	h.vpReplace(addressLabel, "https://first.example")
	if got := vw.address.Peek(); got != "https://first.example" {
		t.Fatalf("Alpha address = %q, want https://first.example", got)
	}

	h.d.selected.Set("s2")
	h.settle("Beta Address Bar loaded", func() bool {
		return vw.sandboxID == "s2" && vw.bitmap.Peek() != nil && vw.address.Peek() == docsTab.Address
	})
	h.vpClick(addressLabel)
	h.vpTT.Key(ui.Cmd, ui.KeyZ)
	h.vpTT.Frame()
	h.vpTT.Frame()
	if got := vw.address.Peek(); got != docsTab.Address {
		t.Errorf("undo in Beta's Address Bar restored %q, want %q", got, docsTab.Address)
	}
}

// Destroying the running sandbox currently shown closes the Viewport window
// and its connections.
func TestDestroyRunningSandboxClosesViewportWindow(t *testing.T) {
	h, _ := browsing(t, 1280, 900, homeTab)
	vw := h.showBrowser()
	h.settle("Viewport running", func() bool { return vw.bitmap.Peek() != nil })
	bc := h.backend.openedBrowsers()[0]
	st := h.backend.opens()[0]

	h.d.destroy("s1")
	h.settle("Viewport closed on destroy", func() bool {
		return h.d.viewport == nil && chanClosed(bc.closed) && chanClosed(st.closed) && h.d.config("s1") == nil
	})
}

// Stopping or destroying a running sandbox transitions its status out of the
// running state immediately when closing live sessions so frames rendered while
// Backend.Stop blocks keep the Pane invariant, show Setup instead of
// paneOpening, and ignore stale live status updates until teardown finishes.
func TestStopAndDestroyTransitionOutOfRunningWhileBackendStops(t *testing.T) {
	cases := []struct {
		name   string
		action func(*Dashboard)
		done   func(*harness, *sandboxView) bool
	}{
		{
			name:   "stop",
			action: func(d *Dashboard) { d.stop("s1") },
			done: func(_ *harness, v *sandboxView) bool {
				return !v.busy && !v.stopping && v.status.State == sandbox.StateStopped
			},
		},
		{
			name:   "destroy",
			action: func(d *Dashboard) { d.destroy("s1") },
			done: func(h *harness, _ *sandboxView) bool {
				return h.d.config("s1") == nil && h.d.view("s1") == nil
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, v := browsing(t, 1280, 900, homeTab)
			vw := h.showBrowser()
			h.settle("Viewport running", func() bool { return vw.bitmap.Peek() != nil })
			bc := h.backend.openedBrowsers()[0]
			st := h.backend.opens()[0]
			sessionsBefore := len(h.backend.opened())
			browsersBefore := len(h.backend.openedBrowsers())

			entered := make(chan struct{})
			release := make(chan struct{})
			var enterOnce, releaseOnce sync.Once
			unlock := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(unlock)

			h.backend.mu.Lock()
			h.backend.stopPause = func() {
				enterOnce.Do(func() { close(entered) })
				<-release
			}
			h.backend.mu.Unlock()

			tc.action(h.d)
			// Immediate frame before Backend.Stop completes must satisfy all invariants.
			h.tt.Frame()
			h.rules()

			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("Backend.Stop was not entered")
			}
			h.settle("Viewport closed while Stop blocks", func() bool {
				return h.d.viewport == nil && chanClosed(bc.closed) && chanClosed(st.closed)
			})
			if v.status.State != sandbox.StateStopped {
				t.Fatalf("status while stopping = %v, want %v", v.status.State, sandbox.StateStopped)
			}
			if len(v.panes) != 0 || len(v.sessions) != 0 || v.root != nil {
				t.Fatalf("live state left while stopping: panes=%d sessions=%d root=%v", len(v.panes), len(v.sessions), v.root)
			}
			if h.tt.HasText(paneOpening) {
				t.Errorf("stopping sandbox rendered %q: %q", paneOpening, h.tt.Texts())
			}
			if !h.tt.HasText(sectionNetwork) {
				t.Errorf("stopping sandbox did not switch to Setup: %q", h.tt.Texts())
			}

			// Late live status updates arriving mid-teardown must not resurrect Panes or browser connections.
			for _, state := range []sandbox.State{sandbox.StateGateOpen, sandbox.StateStarting} {
				h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: state}})
				h.tt.Frame()
				h.rules()
				if v.status.State != sandbox.StateStopped {
					t.Fatalf("late %v update changed stopping status to %v", state, v.status.State)
				}
			}
			if len(v.panes) != 0 || len(v.sessions) != 0 || h.d.viewport != nil {
				t.Fatalf("late status update reopened live UI: panes=%d sessions=%d viewport=%v", len(v.panes), len(v.sessions), h.d.viewport)
			}
			if len(h.backend.opened()) != sessionsBefore || len(h.backend.openedBrowsers()) != browsersBefore {
				t.Fatalf("late status update opened connections: sessions %d->%d browsers %d->%d",
					sessionsBefore, len(h.backend.opened()), browsersBefore, len(h.backend.openedBrowsers()))
			}

			unlock()
			h.settle(tc.name+" completed", func() bool { return tc.done(h, v) })
		})
	}
}

// Attention marks raised while the window is hidden or inactive stay until
// the window is visible and active again.
func TestAttentionMarkIsNotClearedWhileWindowHiddenOrInactive(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.runs("s1")
	v := h.d.view("s1")

	// Window hidden: a raised hand is not cleared by building frames.
	h.tt.SetWindowHidden(true)
	h.d.Apply(sandbox.Update{SandboxID: "s1", Hand: &sandbox.Hand{Session: v.panes[0].session.id}})
	h.tt.Frame()
	if !v.panes[0].session.attention || h.marks() != 1 {
		t.Fatalf("attention cleared while window hidden: attention=%v marks=%d", v.panes[0].session.attention, h.marks())
	}
	h.tt.SetWindowHidden(false)
	h.tt.Frame()
	if v.panes[0].session.attention || h.marks() != 0 {
		t.Fatalf("attention stayed after window shown: attention=%v marks=%d", v.panes[0].session.attention, h.marks())
	}

	// Window inactive: a raised hand is not cleared by building frames.
	h.tt.SetWindowActive(false)
	h.d.Apply(sandbox.Update{SandboxID: "s1", Hand: &sandbox.Hand{Session: v.panes[0].session.id}})
	h.tt.Frame()
	if !v.panes[0].session.attention || h.marks() != 1 {
		t.Fatalf("attention cleared while window inactive: attention=%v marks=%d", v.panes[0].session.attention, h.marks())
	}
	h.tt.SetWindowActive(true)
	h.tt.Frame()
	if v.panes[0].session.attention || h.marks() != 0 {
		t.Fatalf("attention stayed after window activated: attention=%v marks=%d", v.panes[0].session.attention, h.marks())
	}
}

// Stop is enabled while a sandbox is starting and cancels an in-flight
// Start without overwriting StateStopped with StateError.
func TestStopCancelsAnInFlightStart(t *testing.T) {
	startEntered := make(chan struct{})
	releaseStart := make(chan struct{})
	var releaseOnce sync.Once
	base := &fakeBackend{
		runtime: Runtime{SharedFolderRoot: "/Users/Shared/zeolite/shared.noindex"},
	}
	b := &blockingStartBackend{
		fakeBackend: base,
		onStart: func(sandbox.Config) error {
			close(startEntered)
			<-releaseStart
			return context.Canceled
		},
		onStop: func(string) {
			releaseOnce.Do(func() { close(releaseStart) })
		},
	}
	queue := make(chan func(), 256)
	d := New(b, []sandbox.Config{gated("s1", "Research")}, func(fn func()) { queue <- fn }, func(int, int) {})
	tt := ui.NewTester(d.View, 1280, 900)
	t.Cleanup(d.Close)
	drain := func() {
		for {
			select {
			case fn := <-queue:
				fn()
			default:
				tt.Frame()
				return
			}
		}
	}

	if err := tt.Click("Start"); err != nil {
		t.Fatal(err)
	}
	tt.Frame()
	<-startEntered
	v := d.view("s1")
	if v.status.State != sandbox.StateStarting || !v.busy || !v.starting {
		t.Fatalf("while starting: state=%v busy=%v starting=%v", v.status.State, v.busy, v.starting)
	}
	// Stop must be enabled and clickable while Start is blocked.
	if err := tt.Click("Stop"); err != nil {
		t.Fatalf("clicking Stop while starting: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for (v.busy || v.status.State != sandbox.StateStopped) && time.Now().Before(deadline) {
		drain()
		time.Sleep(5 * time.Millisecond)
	}
	if v.status.State != sandbox.StateStopped || v.busy || v.status.Error != "" {
		t.Fatalf("after Stop during Start: state=%v busy=%v err=%q", v.status.State, v.busy, v.status.Error)
	}
}

type blockingStartBackend struct {
	*fakeBackend
	onStart func(sandbox.Config) error
	onStop  func(string)
}

func (b *blockingStartBackend) Start(cfg sandbox.Config) error {
	return b.onStart(cfg)
}

func (b *blockingStartBackend) Stop(id string) error {
	err := b.fakeBackend.Stop(id)
	if b.onStop != nil {
		b.onStop(id)
	}
	return err
}

// A truncated browser selection (ErrSelectionTruncated) may still be copied
// to the Mac clipboard, but Cut refuses to send EditCut or overwrite the
// clipboard so oversized text is never destructively deleted from the page.
func TestViewportTruncatedSelectionAllowsCopyAndRefusesCut(t *testing.T) {
	h, _ := browsing(t, 1280, 900, homeTab)
	vw := h.showBrowser()
	h.settle("Viewport first frame", func() bool { return vw.bitmap.Peek() != nil && vw.stream != nil })
	stream := h.backend.opens()[0]

	h.backend.mu.Lock()
	h.backend.selected = "truncated-prefix"
	h.backend.selectionErr = viewport.ErrSelectionTruncated
	h.backend.mu.Unlock()
	h.vpTT.SetClipboard("keep-me")

	// Cut must query selection, see ErrSelectionTruncated, keep clipboard
	// untouched, and never dispatch EditCut.
	if !vw.Command("cut", true) {
		t.Fatal("Command(cut) returned false on shown Viewport")
	}
	h.settle("selection queried for cut", func() bool { return stream.sawInput("selection") })
	time.Sleep(30 * time.Millisecond)
	h.vpTT.Frame()
	if got := h.vpTT.Clipboard(); got != "keep-me" {
		t.Errorf("clipboard after refused truncated Cut = %q, want keep-me", got)
	}
	if stream.sawInput("edit cut") {
		t.Errorf("truncated Cut dispatched edit cut: %v", stream.inputsSince(0))
	}

	// Copy on the same truncated selection writes the prefix without EditCut.
	if !vw.Command("copy", true) {
		t.Fatal("Command(copy) returned false on shown Viewport")
	}
	h.settle("truncated prefix copied", func() bool { return h.vpTT.Clipboard() == "truncated-prefix" })
	if stream.sawInput("edit cut") {
		t.Errorf("Copy dispatched edit cut: %v", stream.inputsSince(0))
	}
}

// Switching Browser Tabs clears the prior tab's bitmap and suppresses
// page-directed clicks until the newly selected tab's first frame arrives,
// while keeping the Address Bar mounted across the switch.
func TestViewportTabSwitchClearsStaleBitmapAndSuppressesPreFrameInput(t *testing.T) {
	h, _ := browsing(t, 1280, 900, homeTab, docsTab)
	vw := h.showBrowser()
	h.settle("homeTab first frame", func() bool {
		return vw.bitmap.Peek() != nil && vw.stream != nil && vw.stream.Tab() == homeTab.ID
	})

	docsBlocked := make(chan struct{})
	releaseDocs := make(chan struct{})
	var blockOnce sync.Once
	h.backend.mu.Lock()
	h.backend.framePause = func(tab string) {
		if tab != docsTab.ID {
			return
		}
		blockOnce.Do(func() {
			close(docsBlocked)
			<-releaseDocs
		})
	}
	h.backend.mu.Unlock()

	vw.chosen.Set(1)
	h.settle("docsTab stream opened before first frame", func() bool {
		return vw.stream != nil && vw.stream.Tab() == docsTab.ID
	})
	select {
	case <-docsBlocked:
	case <-time.After(2 * time.Second):
		close(releaseDocs)
		t.Fatal("docsTab Next did not hit framePause")
	}

	// Stale bitmap is cleared while the Address Bar stays mounted.
	if vw.bitmap.Peek() != nil {
		close(releaseDocs)
		t.Fatal("prior tab's bitmap stayed painted after switching tabs")
	}
	if _, hasAddr := h.vpTT.Find("Address"); !hasAddr {
		close(releaseDocs)
		t.Fatal("Address Bar unmounted during tab switch")
	}

	// Clicking the canvas before docsTab's first frame arrives must not send
	// stale pointer coordinates into docsTab.
	if err := h.vpTT.Click("Viewport"); err != nil {
		close(releaseDocs)
		t.Fatalf("clicking Viewport before first frame: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	docsStream := h.backend.opens()[1]
	for _, in := range docsStream.inputsSince(0) {
		if strings.HasPrefix(in, "mouse") {
			close(releaseDocs)
			t.Fatalf("pre-frame click leaked into new tab: %v", docsStream.inputsSince(0))
		}
	}

	// Once docsTab's first frame paints, clicks reach docsTab normally.
	close(releaseDocs)
	h.settle("docsTab first frame", func() bool { return vw.bitmap.Peek() != nil && vw.streamShown })
	if err := h.vpTT.Click("Viewport"); err != nil {
		t.Fatalf("clicking Viewport after first frame: %v", err)
	}
	h.settle("post-frame click delivered", func() bool {
		for _, in := range docsStream.inputsSince(0) {
			if strings.HasPrefix(in, "mousePressed ") {
				return true
			}
		}
		return false
	})
}
