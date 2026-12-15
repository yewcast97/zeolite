package dashboard

import (
	"context"
	"errors"
	"image"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
	"zeolite/internal/viewport"
)

// browserReady reports whether the sandbox's Web Test Browser accepts
// connections.
func (v *sandboxView) browserReady() bool {
	return v.workstation.Browser.Ready
}

// activeFrameInterval paces screencast frame acknowledgements when the
// Viewport window is focused (~30 FPS), inactiveFrameInterval paces them
// when unfocused (5 FPS), and resizeDebounce coalesces layout changes before
// sending Emulation.setDeviceMetricsOverride. Tests override these to run
// deterministically without waiting.
var (
	activeFrameInterval   = 33 * time.Millisecond
	inactiveFrameInterval = 200 * time.Millisecond
	resizeDebounce        = 120 * time.Millisecond
)

const (
	// browserPatience bounds one question to the browser: Back, Forward,
	// Selection, NewTab, or CloseTab.
	browserPatience = 10 * time.Second
	// tabTitle is how many characters of a Browser Tab's title its tab shows.
	tabTitle = 28
	// inputBacklog is how much input waits for a stream that takes none
	// before more is dropped.
	inputBacklog = 256
)

// queuedMove is the latest pointer move in a contiguous run of moves so
// rapid motion coalesces in place without reordering around clicks or scrolls.
type queuedMove struct {
	stream ViewportStream
	x, y   float64
	button int
	mods   viewport.Modifiers
}

// viewportWindow is the app's single standalone Viewport window. It keeps its
// own reactive signals so frames and Browser Tab events never invalidate the
// main dashboard window, and follows the selected sandbox as the user moves
// between Cards.
type viewportWindow struct {
	d *Dashboard

	winMu  sync.Mutex
	win    ViewportWindow
	closed bool
	queued []func()

	// ctx is the Viewport window's own UI context, captured when view runs.
	ctx *ui.Context

	// Isolated signals owned by this window.
	rev       *ui.Signal[uint64]
	targetKey *ui.Signal[int]
	everShown *ui.Signal[bool]
	bitmap    *ui.Signal[*ui.Bitmap]
	behind    *ui.Signal[bool]
	chosen    *ui.Signal[int]
	address   *ui.Signal[string]

	// Snapshot of the followed sandbox (main thread only).
	sandboxID   string
	sandboxName string
	wasRunning  bool
	isRunning   bool
	ready       bool
	targetSeq   int

	// Persistent browser-level CDP connection (main thread only).
	browser        BrowserConn
	browserOpening bool
	browserCtx     context.Context
	browserCancel  context.CancelFunc
	tabs           []viewport.BrowserTab
	order          []string
	listings       int
	pendingLinks   []string
	openingTabs    int
	closingTab     string

	// Active Browser Tab's Viewport Stream (main thread only unless noted).
	tab           string
	wantFront     bool
	stream        ViewportStream
	streamOpening bool
	streamShown   bool
	streamCtx     context.Context
	streamCancel  context.CancelFunc
	err           string
	inputs        chan func()

	moveMu      sync.Mutex
	pendingMove *queuedMove

	frameW, frameH int
	pageW, pageH   float64
	boxW, boxH     float32
	sentW, sentH   int
	resizeTimer    *time.Timer

	// shown is signalled by each painted frame of the Viewport window so
	// stream acknowledgements wait until the prior frame is painted.
	shown chan struct{}
	// active reflects the Viewport window's WindowActive signal for frame
	// pacing from the stream goroutine; wakePace cuts short an inactive wait.
	// activeInterval and inactiveInterval snapshot the package pacing vars at
	// window creation so tests overriding them cannot race a stream goroutine.
	active           atomic.Bool
	wakePace         chan struct{}
	activeInterval   time.Duration
	inactiveInterval time.Duration

	// bar is the Address Bar input, frames the box painting the stream, and
	// root the window's root column (repainted to pace the frame loop).
	bar    ui.Element
	frames ui.Element
	root   ui.Element

	sent, sentFrom string
	toBar          bool
	caretX, caretY float32
	composing      bool
	fronting       bool
}

func newViewportWindow(d *Dashboard, snap viewportSnapshot, initialLink string) *viewportWindow {
	vw := &viewportWindow{
		d:           d,
		rev:              ui.NewSignal[uint64](0),
		targetKey:        ui.NewSignal(0),
		everShown:        ui.NewSignal(false),
		bitmap:           ui.NewSignal[*ui.Bitmap](nil),
		behind:      ui.NewSignal(false),
		chosen:      ui.NewSignal(0),
		address:     ui.NewSignal(""),
		sandboxID:        snap.sandboxID,
		sandboxName:      snap.sandboxName,
		wasRunning:       snap.isRunning,
		isRunning:        snap.isRunning,
		ready:            snap.ready,
		wantFront:        true,
		shown:            make(chan struct{}, 1),
		wakePace:         make(chan struct{}, 1),
		activeInterval:   activeFrameInterval,
		inactiveInterval: inactiveFrameInterval,
	}
	vw.active.Store(true)
	if initialLink != "" {
		vw.pendingLinks = []string{initialLink}
	}
	return vw
}

func (vw *viewportWindow) snap() viewportSnapshot {
	return viewportSnapshot{
		sandboxID:   vw.sandboxID,
		sandboxName: vw.sandboxName,
		isRunning:   vw.isRunning,
		ready:       vw.ready,
	}
}

func (vw *viewportWindow) titleText() string {
	return viewportTitle(vw.sandboxName)
}

func (vw *viewportWindow) touch() {
	vw.rev.Set(vw.rev.Peek() + 1)
}

func (vw *viewportWindow) attachWindow(w ViewportWindow) {
	vw.winMu.Lock()
	if vw.closed {
		vw.winMu.Unlock()
		w.Close()
		return
	}
	vw.win = w
	queued := vw.queued
	vw.queued = nil
	vw.winMu.Unlock()
	for _, fn := range queued {
		run := fn
		w.Update(func() {
			if !vw.isClosed() {
				run()
			}
		})
	}
}

func (vw *viewportWindow) isClosed() bool {
	vw.winMu.Lock()
	closed := vw.closed
	vw.winMu.Unlock()
	return closed
}

func (vw *viewportWindow) markClosed() ViewportWindow {
	vw.winMu.Lock()
	vw.closed = true
	vw.queued = nil
	w := vw.win
	vw.win = nil
	vw.winMu.Unlock()
	return w
}

func (vw *viewportWindow) focusWindow() {
	vw.winMu.Lock()
	w := vw.win
	vw.winMu.Unlock()
	if w != nil {
		w.Focus()
	}
}

func (vw *viewportWindow) setWindowTitle(title string) {
	vw.winMu.Lock()
	w := vw.win
	vw.winMu.Unlock()
	if w != nil {
		w.SetTitle(title)
	}
}

// post schedules fn on the Viewport window's engine without bumping rev.
func (vw *viewportWindow) post(fn func()) {
	if fn == nil {
		return
	}
	vw.winMu.Lock()
	if vw.closed {
		vw.winMu.Unlock()
		return
	}
	if vw.win == nil {
		vw.queued = append(vw.queued, fn)
		vw.winMu.Unlock()
		return
	}
	w := vw.win
	vw.winMu.Unlock()
	w.Update(func() {
		if !vw.isClosed() {
			fn()
		}
	})
}

// update schedules fn on the Viewport window's engine and bumps vw.rev only
// (never the main dashboard window's d.rev).
func (vw *viewportWindow) update(fn func()) {
	vw.post(func() {
		if fn != nil {
			fn()
		}
		vw.touch()
	})
}

func (vw *viewportWindow) writeClipboard(text string) {
	if vw.ctx != nil {
		vw.ctx.WriteClipboard(text)
	}
}

func (vw *viewportWindow) shutdown() {
	vw.closeConnections()
	if w := vw.markClosed(); w != nil {
		w.Close()
	}
}

func (vw *viewportWindow) closeConnections() {
	vw.closeStream()
	vw.closeBrowser()
}

func (vw *viewportWindow) closeBrowser() {
	if vw.browserCancel != nil {
		vw.browserCancel()
		vw.browserCancel = nil
	}
	vw.browserCtx = nil
	if conn := vw.browser; conn != nil {
		vw.browser = nil
		go conn.Close()
	}
	vw.browserOpening = false
	vw.openingTabs = 0
	vw.closingTab = ""
}

func (vw *viewportWindow) closeStream() {
	if vw.resizeTimer != nil {
		vw.resizeTimer.Stop()
		vw.resizeTimer = nil
	}
	if vw.streamCancel != nil {
		vw.streamCancel()
		vw.streamCancel = nil
	}
	vw.streamCtx = nil
	if stream := vw.stream; stream != nil {
		vw.stream = nil
		go stream.Close()
	}
	vw.clearPendingMove()
	vw.streamOpening = false
	vw.streamShown = false
	vw.fronting = false
	vw.composing = false
	vw.sentW, vw.sentH = 0, 0
}

// clearFrame drops the previously painted tab's bitmap and geometry so
// neither stale visuals nor stale coordinate scaling reach a newly
// selected tab before its first frame arrives.
func (vw *viewportWindow) clearFrame() {
	vw.streamShown = false
	vw.bitmap.Set(nil)
	vw.frameW, vw.frameH = 0, 0
	vw.pageW, vw.pageH = 0, 0
}

func (vw *viewportWindow) applyTarget(snap viewportSnapshot, initialLink string) {
	vw.closeConnections()
	vw.sandboxID = snap.sandboxID
	vw.sandboxName = snap.sandboxName
	vw.wasRunning = snap.isRunning
	vw.isRunning = snap.isRunning
	vw.ready = snap.ready
	vw.targetSeq++
	seq := vw.targetSeq

	vw.tabs = nil
	vw.order = nil
	vw.listings = 0
	vw.pendingLinks = nil
	if initialLink != "" {
		vw.pendingLinks = []string{initialLink}
	}
	vw.tab = ""
	vw.wantFront = true
	vw.err = ""
	vw.sent, vw.sentFrom = "", ""
	vw.toBar = false
	vw.streamShown = false
	vw.frameW, vw.frameH = 0, 0
	vw.pageW, vw.pageH = 0, 0

	vw.setWindowTitle(vw.titleText())
	vw.post(func() {
		if vw.targetSeq != seq {
			return
		}
		vw.everShown.Set(false)
		vw.bitmap.Set(nil)
		vw.behind.Set(false)
		vw.chosen.Set(0)
		vw.address.Set("")
		vw.targetKey.Set(vw.targetKey.Peek() + 1)
		vw.reconcile()
		vw.touch()
	})
}

func (vw *viewportWindow) applyUpdate(snap viewportSnapshot) {
	titleChanged := snap.sandboxName != vw.sandboxName

	vw.sandboxName = snap.sandboxName
	vw.isRunning = snap.isRunning
	vw.wasRunning = vw.wasRunning || snap.isRunning
	vw.ready = snap.ready

	dropped := !snap.isRunning || !snap.ready
	if dropped {
		vw.closeConnections()
		vw.tabs = nil
		vw.order = nil
		vw.listings = 0
		vw.tab = ""
		vw.wantFront = true
		vw.err = ""
		vw.sent, vw.sentFrom = "", ""
		vw.streamShown = false
		vw.frameW, vw.frameH = 0, 0
		vw.pageW, vw.pageH = 0, 0
	}
	if titleChanged {
		vw.setWindowTitle(vw.titleText())
	}
	vw.post(func() {
		if dropped {
			vw.everShown.Set(false)
			vw.bitmap.Set(nil)
			vw.behind.Set(false)
			vw.chosen.Set(0)
			vw.address.Set("")
		}
		vw.reconcile()
		vw.touch()
	})
}

func (vw *viewportWindow) queueLink(address string) {
	vw.post(func() {
		if vw.browser != nil {
			vw.openTab(address, false, nil)
			return
		}
		vw.pendingLinks = append(vw.pendingLinks, address)
		if vw.err != "" {
			vw.err = ""
		}
		vw.reconcile()
		vw.touch()
	})
}

// reconcile starts the persistent browser connection and active tab stream
// whenever the followed sandbox is ready and no error pauses retries.
func (vw *viewportWindow) reconcile() {
	if !vw.isRunning || !vw.ready || vw.err != "" {
		return
	}
	if vw.browser == nil && !vw.browserOpening {
		vw.openBrowser()
	}
	if vw.stream == nil && !vw.streamOpening && vw.tab != "" {
		vw.openStream()
	}
}

func (vw *viewportWindow) openBrowser() {
	vw.browserOpening = true
	vw.err = ""
	d, id := vw.d, vw.sandboxID
	ctx, cancel := context.WithCancel(context.Background())
	vw.browserCtx = ctx
	vw.browserCancel = cancel
	go func() {
		conn, err := d.backend.OpenBrowser(id)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			vw.update(func() {
				if ctx.Err() == nil {
					vw.browserOpening = false
					vw.err = "Could not list Browser Tabs: " + err.Error()
				}
			})
			return
		}
		if ctx.Err() != nil {
			conn.Close()
			return
		}
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		vw.update(func() {
			if ctx.Err() != nil {
				return
			}
			stop()
			vw.browserOpening = false
			vw.browser = conn
			if len(vw.pendingLinks) > 0 {
				links := vw.pendingLinks
				vw.pendingLinks = nil
				for _, link := range links {
					vw.openTab(link, false, nil)
				}
			}
		})
		for {
			tabs, err := conn.NextTabs(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				vw.update(func() {
					if ctx.Err() != nil {
						return
					}
					vw.closeBrowser()
					if vw.stream == nil && !vw.streamOpening && vw.err == "" {
						vw.err = "Could not list Browser Tabs: " + err.Error()
					}
				})
				return
			}
			vw.update(func() {
				if ctx.Err() != nil {
					return
				}
				vw.takeTabs(tabs)
				vw.reconcile()
			})
		}
	}()
}

// takeTabs records the latest Browser Tab snapshot delivered by the browser.
// Each tab stays at the index where the window first saw it; new ones appear
// at the end. When no tab is shown yet and no tab creation is in flight, it
// picks the browser's first tab or opens a blank one.
func (vw *viewportWindow) takeTabs(tabs []viewport.BrowserTab) {
	wanted := ""
	if ch := vw.chosen.Peek(); ch != vw.shownIndex() && ch >= 0 && ch < len(vw.tabs) {
		wanted = vw.tabs[ch].ID
	}
	now := make(map[string]viewport.BrowserTab, len(tabs))
	vw.order = vw.order[:0]
	for _, tab := range tabs {
		now[tab.ID] = tab
		vw.order = append(vw.order, tab.ID)
	}
	var kept []viewport.BrowserTab
	for _, tab := range vw.tabs {
		if latest, there := now[tab.ID]; there {
			kept = append(kept, latest)
			delete(now, tab.ID)
		}
	}
	for _, tab := range tabs {
		if _, unseen := now[tab.ID]; unseen {
			kept = append(kept, tab)
		}
	}
	vw.tabs = kept
	vw.listings++
	if vw.tab == "" && vw.openingTabs == 0 && len(vw.pendingLinks) == 0 && vw.err == "" {
		if len(vw.order) > 0 {
			vw.tab = vw.order[0]
			vw.wantFront = true
		} else {
			vw.openTab(blankAddress, true, nil)
		}
	}
	idx := vw.shownIndex()
	if at := slices.IndexFunc(vw.tabs, func(t viewport.BrowserTab) bool { return t.ID == wanted }); at >= 0 {
		idx = at
	}
	vw.chosen.Set(idx)
	vw.syncAddress()
}

func (vw *viewportWindow) otherTab(except string) string {
	for _, id := range vw.order {
		if id != except {
			return id
		}
	}
	return ""
}

func (vw *viewportWindow) openStream() {
	vw.streamOpening = true
	vw.err = ""
	d, id, tab, bringFront := vw.d, vw.sandboxID, vw.tab, vw.wantFront
	vw.wantFront = false
	vw.sentW, vw.sentH = 0, 0
	ctx, cancel := context.WithCancel(context.Background())
	vw.streamCtx = ctx
	vw.streamCancel = cancel
	inputs := make(chan func(), inputBacklog)
	vw.inputs = inputs
	vw.clearPendingMove()
	go func() {
		stream, err := d.backend.OpenViewport(id, tab)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			vw.update(func() {
				if ctx.Err() == nil {
					vw.streamOpening, vw.err, vw.tab = false, err.Error(), ""
					vw.chosen.Set(vw.shownIndex())
				}
			})
			return
		}
		if ctx.Err() != nil {
			stream.Close()
			return
		}
		// Close off the main thread whenever ctx cancels before post attaches
		// the stream (including during window close or app quit).
		stop := context.AfterFunc(ctx, func() { stream.Close() })
		vw.update(func() {
			if ctx.Err() != nil {
				return
			}
			stop()
			vw.streamOpening = false
			vw.stream = stream
			vw.tab = stream.Tab()
			vw.chosen.Set(vw.shownIndex())
			vw.behind.Set(stream.Behind())
			if bringFront {
				vw.send(func() { stream.Front() })
			}
			vw.sendResizeNow()
		})
		go func() {
			for {
				select {
				case input := <-inputs:
					input()
				case <-ctx.Done():
					return
				}
			}
		}()
		if ch := stream.BehindChanged(); ch != nil {
			go func() {
				for {
					select {
					case <-ch:
						b := stream.Behind()
						vw.post(func() {
							if ctx.Err() == nil && vw.stream == stream {
								vw.behind.Set(b)
							}
						})
					case <-ctx.Done():
						return
					}
				}
			}()
		}
		for {
			frame, err := stream.Next(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				vw.update(func() {
					if ctx.Err() != nil {
						return
					}
					gone := vw.tab
					vw.closeStream()
					vw.clearFrame()
					vw.tab = ""
					vw.behind.Set(false)
					if other := vw.otherTab(gone); other != "" {
						vw.tab = other
						vw.wantFront = true
						vw.chosen.Set(vw.shownIndex())
						vw.reconcile()
						return
					}
					vw.err = "Viewport Stream ended: " + err.Error()
				})
				return
			}
			// Forget builds from before this frame, then wait for the one
			// that paints it.
			select {
			case <-vw.shown:
			default:
			}
			vw.post(func() {
				if ctx.Err() == nil && vw.stream == stream {
					vw.show(frame)
				}
			})
			select {
			case <-vw.shown:
			case <-ctx.Done():
				return
			}
			if !vw.paceNextFrame(ctx) {
				return
			}
		}
	}()
}

// paceNextFrame delays the next stream.Next call (which sends
// Page.screencastFrameAck) to cap CPU when the page animates continuously.
// Returns false when ctx ends.
func (vw *viewportWindow) paceNextFrame(ctx context.Context) bool {
	if vw.active.Load() {
		if vw.activeInterval <= 0 {
			return true
		}
		timer := time.NewTimer(vw.activeInterval)
		defer timer.Stop()
		select {
		case <-timer.C:
			return true
		case <-ctx.Done():
			return false
		}
	}
	// Drain any prior wakeup before re-checking active so a focus transition
	// cannot leave the loop sleeping for the full inactive interval.
	select {
	case <-vw.wakePace:
	default:
	}
	if vw.active.Load() {
		return vw.paceNextFrame(ctx)
	}
	if vw.inactiveInterval <= 0 {
		return true
	}
	timer := time.NewTimer(vw.inactiveInterval)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-vw.wakePace:
		return true
	case <-ctx.Done():
		return false
	}
}

func (vw *viewportWindow) shownIndex() int {
	for i, tab := range vw.tabs {
		if tab.ID == vw.tab {
			return i
		}
	}
	return 0
}

func (vw *viewportWindow) shownAddress() string {
	listed := ""
	for _, tab := range vw.tabs {
		if tab.ID == vw.tab {
			listed = tab.Address
		}
	}
	if vw.sent != "" && listed == vw.sentFrom {
		return vw.sent
	}
	vw.sent = ""
	return listed
}

// openLink takes a link that the sandbox's user Command-clicked in the
// session's Pane, and always reports that it did: nothing on this Mac opens
// a link a session printed. A web address, when the sandbox's Web Test
// Browser is ready (and memory allows, or its Viewport window is already
// shown), opens in a new Browser Tab in the standalone Viewport window
// without dividing Terminal Panes. Anything else goes to this Mac's
// clipboard and nowhere else. The address is the session's word, the one
// thing a click takes of what a session printed.
func (s *session) openLink(link string) bool {
	v := s.sv
	from := v.paneOf(s)
	web := strings.HasPrefix(link, "http://") || strings.HasPrefix(link, "https://")
	if web && from != nil &&
		(v.d.viewport != nil || v.d.openViewportWindow != nil) &&
		v.browserReady() && (!v.memoryIsNearlyFull() || v.d.viewportShowing(v.id)) {
		v.d.post(func() {
			if !running(v.status.State) || v.paneOf(s) != from {
				return
			}
			if !v.browserReady() || (v.memoryIsNearlyFull() && !v.d.viewportShowing(v.id)) {
				v.copyLink(from, link)
				return
			}
			v.d.openViewport(v.id, link)
		})
		return true
	}
	v.copyLink(from, link)
	return true
}

// blankAddress is where a new Browser Tab is that was sent nowhere yet.
const blankAddress = "about:blank"

// openTab opens a new Browser Tab at address on the persistent browser
// connection and shows it. When typing is true, the Address Bar is emptied
// and focused once mounted.
func (vw *viewportWindow) openTab(address string, typing bool, then func(shown bool)) {
	conn, bctx := vw.browser, vw.browserCtx
	if conn == nil || bctx == nil {
		vw.err = "Could not open Browser Tab: browser connection is closed"
		vw.touch()
		if then != nil {
			then(false)
		}
		return
	}
	vw.openingTabs++
	go func() {
		ctx, cancel := context.WithTimeout(bctx, browserPatience)
		defer cancel()
		tab, err := conn.NewTab(ctx, address)
		vw.update(func() {
			if bctx.Err() != nil || vw.browser != conn {
				return
			}
			vw.openingTabs--
			if err != nil {
				vw.err = "Could not open Browser Tab: " + err.Error()
			} else {
				vw.err = ""
				vw.switchTo(tab, true)
				if typing {
					vw.toBar = true
					vw.address.Set("")
				}
				vw.reconcile()
			}
			if then != nil {
				then(err == nil)
			}
		})
	}()
}

// switchTo replaces the active stream with tab and clears the previous
// tab's bitmap and geometry while keeping the chrome mounted.
func (vw *viewportWindow) switchTo(tab string, bringFront bool) {
	vw.closeStream()
	vw.clearFrame()
	vw.tab, vw.wantFront, vw.sent = tab, bringFront, ""
	vw.behind.Set(false)
	vw.chosen.Set(vw.shownIndex())
}

// navigate sends the Browser Tab shown to what the Address Bar holds, and
// returns keyboard focus to the frames.
func (vw *viewportWindow) navigate() {
	stream, address := vw.stream, viewport.Address(vw.address.Peek())
	if stream == nil || address == "" {
		return
	}
	vw.sent = ""
	vw.sentFrom = vw.shownAddress()
	vw.sent = address
	vw.address.Set(address)
	vw.frames.Focus()
	vw.send(func() { stream.Navigate(address) })
}

func (vw *viewportWindow) clearPendingMove() {
	vw.moveMu.Lock()
	vw.pendingMove = nil
	vw.moveMu.Unlock()
}

// send queues a non-move input behind earlier inputs and ends any active
// pointer-move coalescing slot so moves never reorder past clicks or keys.
func (vw *viewportWindow) send(input func()) bool {
	vw.clearPendingMove()
	return vw.enqueue(input)
}

func (vw *viewportWindow) enqueue(input func()) bool {
	select {
	case vw.inputs <- input:
		return true
	default:
		return false
	}
}

// queueMove coalesces consecutive pointer moves on the same stream and button
// into one pending queue slot while preserving order relative to all other
// events.
func (vw *viewportWindow) queueMove(m queuedMove) {
	vw.moveMu.Lock()
	if vw.pendingMove != nil && vw.pendingMove.stream == m.stream && vw.pendingMove.button == m.button {
		*vw.pendingMove = m
		vw.moveMu.Unlock()
		return
	}
	slot := &m
	vw.pendingMove = slot
	vw.moveMu.Unlock()
	if !vw.enqueue(func() {
		vw.moveMu.Lock()
		ev := *slot
		if vw.pendingMove == slot {
			vw.pendingMove = nil
		}
		vw.moveMu.Unlock()
		ev.stream.Pointer(viewport.PointerMoved, ev.x, ev.y, ev.button, 0, ev.mods)
	}) {
		vw.moveMu.Lock()
		if vw.pendingMove == slot {
			vw.pendingMove = nil
		}
		vw.moveMu.Unlock()
	}
}

func clampedFrameSize(bw, bh float32) (int, int) {
	w := max(viewport.MinFrameWidth, min(viewport.MaxFrameWidth, int(bw+0.5)))
	h := max(viewport.MinFrameHeight, min(viewport.MaxFrameHeight, int(bh+0.5)))
	return w, h
}

func (vw *viewportWindow) onFramesBox(bw, bh float32) {
	if bw == vw.boxW && bh == vw.boxH {
		return
	}
	vw.boxW, vw.boxH = bw, bh
	if vw.stream == nil || bw <= 0 || bh <= 0 {
		return
	}
	w, h := clampedFrameSize(bw, bh)
	if w == vw.sentW && h == vw.sentH {
		return
	}
	if vw.resizeTimer != nil {
		vw.resizeTimer.Stop()
	}
	if resizeDebounce <= 0 {
		vw.sendResizeNow()
		return
	}
	vw.resizeTimer = time.AfterFunc(resizeDebounce, func() {
		vw.post(vw.sendResizeNow)
	})
}

func (vw *viewportWindow) sendResizeNow() {
	stream := vw.stream
	if stream == nil || vw.boxW <= 0 || vw.boxH <= 0 {
		return
	}
	w, h := clampedFrameSize(vw.boxW, vw.boxH)
	if w == vw.sentW && h == vw.sentH {
		return
	}
	vw.sentW, vw.sentH = w, h
	vw.send(func() { stream.Resize(w, h) })
}

func (vw *viewportWindow) along(step func(ViewportStream, context.Context) error) {
	stream := vw.stream
	if stream == nil {
		return
	}
	vw.sent = ""
	vw.send(func() { withBrowserTimeout(func(ctx context.Context) { step(stream, ctx) }) })
}

// backLabel, forwardLabel, newTabLabel and closeTabLabel are what the
// controls beside the Address Bar say they do.
const (
	backLabel     = "Back"
	forwardLabel  = "Forward"
	newTabLabel   = "New Browser Tab"
	closeTabLabel = "Close Browser Tab"
)

func withBrowserTimeout(question func(context.Context)) {
	ctx, cancel := context.WithTimeout(context.Background(), browserPatience)
	defer cancel()
	question(ctx)
}

// copy puts the text selected in the page on this Mac's clipboard, as its
// user asked by Copy or Cut, and with Cut has the page cut it only after
// the full selection has reached this Mac's clipboard. It is the page's
// word, and goes nowhere else.
func (vw *viewportWindow) copy(cut bool) {
	stream, sctx := vw.stream, vw.streamCtx
	if stream == nil || sctx == nil {
		return
	}
	vw.send(func() {
		ctx, cancel := context.WithTimeout(sctx, browserPatience)
		defer cancel()
		text, err := stream.Selection(ctx)
		truncated := errors.Is(err, viewport.ErrSelectionTruncated)
		if (err != nil && !truncated) || text == "" {
			return
		}
		if cut && truncated {
			return
		}
		if !cut {
			vw.post(func() {
				if sctx.Err() == nil && vw.stream == stream {
					vw.writeClipboard(text)
				}
			})
			return
		}
		wrote := make(chan bool, 1)
		vw.post(func() {
			if sctx.Err() != nil || vw.stream != stream {
				wrote <- false
				return
			}
			vw.writeClipboard(text)
			wrote <- true
		})
		select {
		case ok := <-wrote:
			if ok && sctx.Err() == nil {
				stream.Edit(viewport.EditCut)
			}
		case <-ctx.Done():
		}
	})
}

// closeTab closes the Browser Tab shown via the persistent browser connection.
// When it is the browser's last tab, a blank tab is opened and shown first so
// the Viewport window is never left without a tab.
func (vw *viewportWindow) closeTab() {
	conn, bctx, tab := vw.browser, vw.browserCtx, vw.tab
	if conn == nil || bctx == nil || tab == "" || vw.closingTab == tab {
		return
	}
	vw.closingTab = tab
	if vw.otherTab(tab) != "" {
		go vw.closeTabOn(conn, bctx, tab)
		return
	}
	vw.openTab(blankAddress, true, func(shown bool) {
		if !shown {
			if vw.closingTab == tab {
				vw.closingTab = ""
			}
			return
		}
		if vw.browser == conn && bctx.Err() == nil {
			go vw.closeTabOn(conn, bctx, tab)
		}
	})
}

func (vw *viewportWindow) closeTabOn(conn BrowserConn, bctx context.Context, tab string) {
	ctx, cancel := context.WithTimeout(bctx, browserPatience)
	defer cancel()
	err := conn.CloseTab(ctx, tab)
	vw.update(func() {
		if bctx.Err() != nil || vw.browser != conn || vw.closingTab != tab {
			return
		}
		vw.closingTab = ""
		if err != nil {
			vw.err = "Could not close Browser Tab: " + err.Error()
		}
	})
}

// cleanLine removes control and bidirectional formatting characters from
// untrusted display text and collapses whitespace controls to spaces.
func cleanLine(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r) || r == 0x061C || r == 0x200E || r == 0x200F ||
			(r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069):
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func (vw *viewportWindow) tabTitles() []string {
	titles := make([]string, len(vw.tabs))
	for i, tab := range vw.tabs {
		title := cleanLine(tab.Title)
		if title == "" {
			title = cleanLine(tab.Address)
		}
		if title == "" {
			title = "Untitled"
		}
		if runes := []rune(title); len(runes) > tabTitle {
			title = string(runes[:tabTitle]) + "…"
		}
		titles[i] = title
	}
	return titles
}

// show updates the bitmap in place without touching vw.rev or d.rev.
func (vw *viewportWindow) show(f viewport.Frame) {
	vw.streamShown = true
	if !vw.everShown.Peek() {
		vw.everShown.Set(true)
	}
	b := f.Image.Bounds()
	bm := vw.bitmap.Peek()
	if bm == nil || b.Dx() != vw.frameW || b.Dy() != vw.frameH {
		vw.frameW, vw.frameH = b.Dx(), b.Dy()
		bm = ui.NewBitmap(image.NewRGBA(image.Rect(0, 0, vw.frameW, vw.frameH)))
		vw.bitmap.Set(bm)
	}
	vw.pageW, vw.pageH = f.PageWidth, f.PageHeight
	if ycc, ok := f.Image.(*image.YCbCr); ok && ycc.SubsampleRatio == image.YCbCrSubsampleRatio420 {
		bm.UpdateYUV(&ui.YUVImage{
			Format:    ui.I420,
			Width:     b.Dx(),
			Height:    b.Dy(),
			Planes:    [3][]byte{ycc.Y, ycc.Cb, ycc.Cr},
			Strides:   [3]int{ycc.YStride, ycc.CStride, ycc.CStride},
			Matrix:    ui.BT601,
			FullRange: true,
		})
	} else {
		bm.Update(f.Image)
	}
	vw.root.Repaint()
	vw.frames.Repaint()
}

// toPage maps a point of the frames box to the page shown, fitted inside the
// box with its proportions preserved.
func (vw *viewportWindow) toPage(x, y float32) (float64, float64) {
	if vw.boxW <= 0 || vw.boxH <= 0 || vw.frameW == 0 || vw.frameH == 0 {
		return 0, 0
	}
	scale := min(vw.boxW/float32(vw.frameW), vw.boxH/float32(vw.frameH))
	offX := (vw.boxW - float32(vw.frameW)*scale) / 2
	offY := (vw.boxH - float32(vw.frameH)*scale) / 2
	fx := float64((x-offX)/scale) / float64(vw.frameW)
	fy := float64((y-offY)/scale) / float64(vw.frameH)
	fx, fy = max(0, min(1, fx)), max(0, min(1, fy))
	return fx * vw.pageW, fy * vw.pageH
}

var editCommands = map[string]viewport.EditCommand{
	"selectAll": viewport.EditSelectAll, "undo": viewport.EditUndo, "redo": viewport.EditRedo,
}

var viewportKeys = map[ui.Key]viewport.Key{
	ui.KeyEnter: viewport.KeyEnter, ui.KeyTab: viewport.KeyTab, ui.KeyBackspace: viewport.KeyBackspace,
	ui.KeyDelete: viewport.KeyDelete, ui.KeyEscape: viewport.KeyEscape,
	ui.KeyLeft: viewport.KeyLeft, ui.KeyRight: viewport.KeyRight, ui.KeyUp: viewport.KeyUp, ui.KeyDown: viewport.KeyDown,
	ui.KeyHome: viewport.KeyHome, ui.KeyEnd: viewport.KeyEnd, ui.KeyPageUp: viewport.KeyPageUp, ui.KeyPageDown: viewport.KeyPageDown,
}

func viewportMods(m ui.Modifiers) viewport.Modifiers {
	var out viewport.Modifiers
	if m&ui.Shift != 0 {
		out |= viewport.Shift
	}
	if m&ui.Ctrl != 0 {
		out |= viewport.Control
	}
	if m&ui.Alt != 0 {
		out |= viewport.Alt
	}
	if m&ui.Super != 0 {
		out |= viewport.Meta
	}
	return out
}

func (vw *viewportWindow) ensureBoxBounds() {
	if vw.boxW <= 0 || vw.boxH <= 0 {
		r := vw.frames.Bounds()
		vw.boxW, vw.boxH = r.W, r.H
	}
}

func (vw *viewportWindow) onPointer(ev ui.PointerEvent) {
	stream := vw.stream
	if stream == nil {
		return
	}
	if !vw.streamShown {
		switch ev.Kind {
		case ui.PointerPress:
			if stream.Behind() {
				vw.caretX, vw.caretY = ev.Window.X, ev.Window.Y
				vw.frames.Focus()
				vw.fronting = true
				vw.send(func() { stream.Front() })
			}
		case ui.PointerRelease:
			if vw.fronting {
				vw.fronting = false
			}
		}
		return
	}
	vw.ensureBoxBounds()
	x, y := vw.toPage(ev.X, ev.Y)
	mods := viewportMods(ev.Mods)
	switch ev.Kind {
	case ui.PointerMove:
		vw.queueMove(queuedMove{stream: stream, x: x, y: y, button: ev.Button, mods: mods})
	case ui.PointerPress:
		vw.caretX, vw.caretY = ev.Window.X, ev.Window.Y
		vw.frames.Focus()
		// A press on a Browser Tab that stands behind another brings it
		// forward and is not sent into its page.
		if stream.Behind() {
			vw.fronting = true
			vw.send(func() { stream.Front() })
			return
		}
		vw.fronting = false
		vw.send(func() { stream.Pointer(viewport.PointerPressed, x, y, ev.Button, max(1, ev.Clicks), mods) })
	case ui.PointerRelease:
		if vw.fronting {
			vw.fronting = false
			return
		}
		vw.send(func() { stream.Pointer(viewport.PointerReleased, x, y, ev.Button, max(1, ev.Clicks), mods) })
	}
}

func (vw *viewportWindow) onPointerMove(lx, ly float32) {
	stream := vw.stream
	if stream == nil || !vw.streamShown {
		return
	}
	vw.ensureBoxBounds()
	x, y := vw.toPage(lx, ly)
	mods := viewportMods(ui.Current().Modifiers())
	vw.queueMove(queuedMove{stream: stream, x: x, y: y, button: 0, mods: mods})
}

func (vw *viewportWindow) onScroll(ev ui.ScrollEvent) bool {
	stream := vw.stream
	if stream == nil || !vw.streamShown {
		return false
	}
	vw.ensureBoxBounds()
	x, y := vw.toPage(ev.X, ev.Y)
	mods := viewportMods(ev.Mods)
	vw.send(func() { stream.Scroll(x, y, float64(ev.DX), float64(ev.DY), mods) })
	return true
}

func (vw *viewportWindow) onKey(ev ui.KeyEvent) bool {
	return vw.handleKey(ev, true)
}

// KeyReleased implements the optional TextClient key-release hook.
func (vw *viewportWindow) KeyReleased(ev ui.KeyEvent) bool {
	return vw.handleKey(ev, false)
}

func (vw *viewportWindow) handleKey(ev ui.KeyEvent, down bool) bool {
	stream := vw.stream
	if stream == nil {
		return false
	}
	back := ev.Key == ui.KeyBack || ev.Mods == ui.Super && ev.Key == ui.KeyBracketLeft
	forward := ev.Key == ui.KeyForward || ev.Mods == ui.Super && ev.Key == ui.KeyBracketRight
	if back || forward {
		step := ViewportStream.Back
		if forward {
			step = ViewportStream.Forward
		}
		if down {
			vw.along(step)
		}
		return true
	}
	if !vw.streamShown {
		return false
	}
	key, ok := viewportKeys[ev.Key]
	if !ok {
		return false
	}
	mods := viewportMods(ev.Mods)
	vw.send(func() { stream.PressKey(key, down, mods) })
	return true
}

// InsertText implements ui.TextClient.
func (vw *viewportWindow) InsertText(text string, _ bool, _, _ int) {
	vw.composing = false
	if stream := vw.stream; stream != nil && vw.streamShown {
		vw.send(func() { stream.Text(text) })
	}
}

// Compose implements ui.TextClient.
func (vw *viewportWindow) Compose(text string, caret int, _ bool, _, _ int) {
	if stream := vw.stream; stream != nil && vw.streamShown {
		vw.composing = text != ""
		vw.send(func() { stream.Compose(text, caret) })
		return
	}
	vw.composing = false
}

// EndComposition implements ui.TextClient.
func (vw *viewportWindow) EndComposition() {
	if !vw.composing {
		return
	}
	vw.composing = false
	if stream := vw.stream; stream != nil {
		vw.send(func() { stream.Compose("", 0) })
	}
}

// TextInputState implements ui.TextClient, returning the last click's
// position in window coordinates.
func (vw *viewportWindow) TextInputState() ui.TextInputState {
	return ui.TextInputState{Caret: ui.Rect{X: vw.caretX, Y: vw.caretY, W: 1, H: textBody}}
}

// Command handles Edit menu commands while the Viewport frames have focus.
func (vw *viewportWindow) Command(name string, run bool) bool {
	stream := vw.stream
	if stream == nil || !vw.streamShown {
		return false
	}
	if command, edits := editCommands[name]; edits {
		if run {
			vw.send(func() { stream.Edit(command) })
		}
		return true
	}
	switch name {
	case "copy", "cut":
		if run {
			vw.copy(name == "cut")
		}
		return true
	case "paste":
		if run && vw.ctx != nil {
			if text := vw.ctx.Clipboard().Text(); text != "" {
				vw.send(func() { stream.Text(text) })
			}
		}
		return true
	}
	return false
}

// behindSays is what the Viewport window says while its Browser Tab stands
// behind another in Chromium's window, where it draws nothing.
const behindSays = "Browser Tab is inactive — click to bring to front"

func (vw *viewportWindow) signalShown() {
	select {
	case vw.shown <- struct{}{}:
	default:
	}
}

func (vw *viewportWindow) syncAddress() {
	if !vw.bar.Focused() && !vw.toBar {
		addr := vw.shownAddress()
		if vw.address.Peek() != addr {
			vw.address.Set(addr)
		}
	}
	if vw.toBar && vw.bar.Valid() {
		vw.toBar = false
		vw.bar.Focus()
	}
}

// view builds the standalone Viewport window's interface.
func (vw *viewportWindow) view() {
	c := ui.Current()
	c.SetTheme(windowTheme)
	vw.ctx = c
	t := windowTheme
	titleBar := c.TitleBar()

	vw.active.Store(c.WindowActive().Peek())
	ui.Watch(c.WindowActive().Get, func(active, _ bool) {
		vw.active.Store(active)
		if active {
			select {
			case vw.wakePace <- struct{}{}:
			default:
			}
		}
	})

	ui.Column().Key("viewport-window").
		Style(s.Width(s.Fill), s.Height(s.Fill), s.Background(t.Background)).
		Ref(&vw.root).
		Draw(func(_ *ui.Painter, _ ui.Rect) { vw.signalShown() }).
		Children(func() {
			ui.Watch(func() struct {
				rev    uint64
				chosen int
			} {
				return struct {
					rev    uint64
					chosen int
				}{vw.rev.Get(), vw.chosen.Get()}
			}, func(st, _ struct {
				rev    uint64
				chosen int
			}) {
				if vw.err != "" {
					vw.root.Repaint()
					return
				}
				if st.chosen != vw.shownIndex() && st.chosen >= 0 && st.chosen < len(vw.tabs) {
					vw.switchTo(vw.tabs[st.chosen].ID, true)
				}
				vw.reconcile()
				vw.root.Repaint()
			})

			// Title bar row: left-padded past macOS traffic lights when inset.
			ui.Row().Key("viewport-header").Style(
				s.Height(headerHeight), s.NoShrink(true), s.Width(s.Fill),
				s.Gap(t.Space(2)), s.Align(s.Center),
				s.Font(chromeFont), s.Background(panelTheme.Background),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(t.Border),
				s.Dynamic(func() s.Attr {
					left := max(titleBar.Get().Left+t.Space(3), t.Space(4))
					return s.Padding(0, t.Space(4), 0, left)
				}),
			).DragWindow().Children(func() {
				ui.Text(func() string {
					vw.rev.Get()
					return vw.sandboxName
				}).Style(s.FontSize(textTitle), s.FontWeight(s.Bold), s.MaxLines(1), s.Shrink(1))
				ui.Text(sandbox.BrowserTitle).Style(s.FontSize(textSmall), s.TextColor(t.TextMuted), s.MaxLines(1))
				ui.Spacer()
			})

			// Mount the body per sandbox switch so Address Bar undo state does
			// not bleed from one sandbox into another.
			ui.DynamicOn(vw.targetKey.Get, func(_ int) {
				vw.bodyView()
			})
		})
}

func (vw *viewportWindow) bodyView() {
	t := windowTheme
	ui.Show(func() bool { vw.rev.Get(); return !vw.isRunning },
		func() {
			ui.Column().Style(
				s.Grow(1), s.Width(s.Fill),
				s.Align(s.Center), s.Justify(s.Center),
				s.Padding(t.Space(3)),
			).Children(func() {
				ui.Text(func() string {
					vw.rev.Get()
					return vw.sandboxName + " is not running"
				}).Key("viewport-status").Style(s.TextColor(t.TextMuted))
			})
		},
		func() {
			ui.Show(func() bool { vw.rev.Get(); return vw.err != "" },
				func() {
					ui.Column().Style(
						s.Grow(1), s.Width(s.Fill),
						s.Align(s.Center), s.Justify(s.Center),
						s.Gap(t.Space(2)), s.Padding(t.Space(3)),
					).Children(func() {
						ui.Text(func() string { vw.rev.Get(); return vw.err }).Style(s.TextColor(t.Danger))
						ui.Button("Try Again").Key("viewport-retry").OnClick(func() {
							vw.err = ""
							if vw.tab == "" && vw.listings > 0 && len(vw.order) > 0 {
								vw.tab = vw.order[0]
								vw.wantFront = true
							} else if vw.tab == "" && vw.listings > 0 && vw.browser != nil {
								vw.openTab(blankAddress, true, nil)
							}
							vw.reconcile()
							vw.touch()
						})
					})
				},
				func() {
					ui.Show(func() bool { return vw.everShown.Get() || vw.bitmap.Get() != nil || vw.behind.Get() },
						func() {
							ui.Show(func() bool { vw.rev.Get(); return len(vw.tabs) > 1 }, func() {
								tabStrip("Browser Tabs", vw.chosen, func() []string {
									vw.rev.Get()
									return vw.tabTitles()
								})
							})
							ui.Row().Key("viewport-bar").Style(
								s.NoShrink(true), s.Width(s.Fill), s.MinHeight(stripHeight),
								s.Align(s.Center), s.Gap(t.Space(1)), s.Padding(t.Space(1), t.Space(2)),
								s.Font(chromeFont), s.Background(panelTheme.Background),
								s.BorderWidth(0, 0, 1, 0), s.BorderColor(t.Border),
							).Children(func() {
								glyphButtonIn("viewport-back", glyphBack, backLabel, backLabel, t.Text).
									OnClick(func() { vw.along(ViewportStream.Back) })
								glyphButtonIn("viewport-forward", glyphForward, forwardLabel, forwardLabel, t.Text).
									OnClick(func() { vw.along(ViewportStream.Forward) })
								ui.TextInput(vw.address).Placeholder("Address").OnSubmit(vw.navigate).
									Key("viewport-address").
									Label("Address").
									Style(s.FontSize(textSmall), s.Grow(1), s.Shrink(1), s.MinWidth(0)).
									Ref(&vw.bar).
									OnFocusLeave(vw.syncAddress)
								glyphButtonIn("viewport-new-tab", glyphAdd, newTabLabel, newTabLabel, t.Text).
									OnClick(func() { vw.openTab(blankAddress, true, nil) })
								glyphButtonIn("viewport-close-tab", glyphClose, closeTabLabel, closeTabLabel, t.Text).
									OnClick(func() { vw.closeTab() })
							})
							ui.Watch(func() struct {
								rev uint64
								bm  *ui.Bitmap
							} {
								return struct {
									rev uint64
									bm  *ui.Bitmap
								}{vw.rev.Get(), vw.bitmap.Get()}
							}, func(_, _ struct {
								rev uint64
								bm  *ui.Bitmap
							}) {
								vw.syncAddress()
							})
							ui.Show(vw.behind.Get, func() {
								ui.Row().Key("viewport-behind").Style(
									s.NoShrink(true), s.Width(s.Fill),
									s.Padding(t.Space(1), t.Space(2)), s.Font(chromeFont),
									s.Background(panelTheme.Background),
									s.BorderWidth(0, 0, 1, 0), s.BorderColor(t.Border),
								).Children(func() {
									ui.Text(behindSays).Style(s.FontSize(textSmall), s.TextColor(t.Warning), s.MaxLines(1))
								})
							})
							ui.Box().Key("viewport").
								Style(s.Grow(1), s.Width(s.Fill), s.Background(t.Background)).
								Label("Viewport").
								TextClient(vw).
								Ref(&vw.frames).
								Draw(func(_ *ui.Painter, r ui.Rect) { vw.onFramesBox(r.W, r.H) }).
								OnPointer(vw.onPointer).
								OnPointerMove(vw.onPointerMove).
								OnScroll(vw.onScroll).
								OnKey(vw.onKey).
								Children(func() {
									ui.Show(func() bool { return vw.bitmap.Get() != nil }, func() {
										ui.Image(func() ui.ImageSource { return vw.bitmap.Get() }).Fit(ui.Contain).Style(s.Width(s.Fill), s.Height(s.Fill))
									})
								})
						},
						func() {
							ui.Column().Style(s.Grow(1), s.Width(s.Fill), s.Align(s.Center), s.Justify(s.Center)).Children(func() {
								ui.Text(func() string {
									vw.rev.Get()
									if !vw.ready {
										return "Waiting for " + sandbox.BrowserTitle + " to be ready…"
									}
									return "Connecting to " + sandbox.BrowserTitle + "…"
								}).Style(s.TextColor(t.TextMuted))
							})
						},
					)
				},
			)
		},
	)
}
