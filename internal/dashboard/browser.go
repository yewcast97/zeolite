package dashboard

import (
	"time"

	"zeolite/internal/pack"
)

// ViewportWindow is the app's single standalone window showing a sandbox's
// browser Viewport. *mygo.Window implements it directly.
type ViewportWindow interface {
	Update(fn func())
	SetTitle(title string)
	Focus()
	Close()
}

// viewportSnapshot is the portion of a sandbox's dashboard state that the
// standalone Viewport window renders and connects against.
type viewportSnapshot struct {
	sandboxID   string
	sandboxName string
	isRunning   bool
	hasPack     bool
	pack        pack.Manifest
	ready       bool
}

func (a viewportSnapshot) same(b viewportSnapshot) bool {
	return a.sandboxID == b.sandboxID &&
		a.sandboxName == b.sandboxName &&
		a.isRunning == b.isRunning &&
		a.hasPack == b.hasPack &&
		a.pack.Name == b.pack.Name &&
		a.pack.Title == b.pack.Title &&
		a.pack.ViewportStream == b.pack.ViewportStream &&
		a.ready == b.ready
}

func viewportTitle(sandboxName, packTitle string) string {
	switch {
	case sandboxName != "" && packTitle != "":
		return sandboxName + " — " + packTitle
	case sandboxName != "":
		return sandboxName
	default:
		return "Viewport"
	}
}

func (d *Dashboard) viewportSnapshot(id string) (viewportSnapshot, bool) {
	cfg := d.config(id)
	if cfg == nil {
		return viewportSnapshot{}, false
	}
	snap := viewportSnapshot{
		sandboxID:   id,
		sandboxName: cfg.Name,
	}
	if v := d.views[id]; v != nil {
		snap.isRunning = running(v.status.State)
		if m, ok := v.streamPack(); ok {
			snap.hasPack = true
			snap.pack = m
			snap.ready = snap.isRunning && v.daemonReady(m.Name)
		}
	}
	return snap, true
}

// viewportShowing reports whether the standalone Viewport window is open
// and currently follows sandboxID.
func (d *Dashboard) viewportShowing(sandboxID string) bool {
	return d.viewport != nil && d.viewport.sandboxID == sandboxID
}

// openViewport opens the app's single standalone Viewport window for
// sandboxID, or focuses it when already open. When initialLink is non-empty,
// it opens that address in a new Browser Tab of the sandbox's browser.
func (d *Dashboard) openViewport(sandboxID, initialLink string) {
	v := d.views[sandboxID]
	if v == nil || !running(v.status.State) {
		return
	}
	m, ok := v.streamPack()
	if !ok {
		return
	}
	if vw := d.viewport; vw != nil {
		if vw.sandboxID == sandboxID {
			if initialLink != "" {
				vw.queueLink(initialLink)
			}
			vw.focusWindow()
			vw.post(func() { vw.reconcile() })
			return
		}
		snap, exists := d.viewportSnapshot(sandboxID)
		if !exists {
			return
		}
		vw.applyTarget(snap, initialLink)
		vw.focusWindow()
		d.touch()
		return
	}
	if v.cannotShowBrowser(m) != "" || d.openViewportWindow == nil {
		return
	}
	snap, exists := d.viewportSnapshot(sandboxID)
	if !exists {
		return
	}
	vw := newViewportWindow(d, snap, initialLink)
	d.viewport = vw
	win := d.openViewportWindow(vw.titleText(), vw.view, func() { d.onViewportClosed(vw) })
	if win == nil {
		if d.viewport == vw {
			d.viewport = nil
		}
		vw.shutdown()
		return
	}
	vw.attachWindow(win)
	d.touch()
}

// syncViewport keeps the open standalone Viewport window aligned with the
// selected sandbox and closes it when the sandbox it was running stops or
// is destroyed. Selecting a Shared Folder leaves the current sandbox shown.
func (d *Dashboard) syncViewport() {
	vw := d.viewport
	if vw == nil {
		return
	}
	curSnap, exists := d.viewportSnapshot(vw.sandboxID)
	if !exists {
		d.closeViewportWindow()
		return
	}
	if vw.wasRunning && !curSnap.isRunning {
		d.closeViewportWindow()
		return
	}
	sel := d.selected.Peek()
	if sel != vw.sandboxID {
		if nextSnap, isSandbox := d.viewportSnapshot(sel); isSandbox {
			vw.applyTarget(nextSnap, "")
			d.touch()
			return
		}
	}
	if !curSnap.same(vw.snap()) {
		vw.applyUpdate(curSnap)
	}
}

// closeViewportWindow shuts down the standalone Viewport window and its
// browser connections, leaving the sandbox's Browser Tabs open.
func (d *Dashboard) closeViewportWindow() {
	vw := d.viewport
	if vw == nil {
		return
	}
	d.viewport = nil
	vw.shutdown()
	d.touch()
}

// onViewportClosed handles the user or toolkit closing the Viewport window.
func (d *Dashboard) onViewportClosed(vw *viewportWindow) {
	if d.viewport == vw {
		d.viewport = nil
		vw.closeConnections()
		vw.markClosed()
		d.touch()
		return
	}
	vw.closeConnections()
	vw.markClosed()
}

// memoryIsFull is what the Header's browser control says while the sandbox
// has too much of its memory in use to open the Viewport window.
const memoryIsFull = "Sandbox memory is nearly full"

// memoryIsNearlyFull is whether the sandbox has so much of its memory in
// use that its browser's Viewport is not opened. Where its workstation
// could not say how much it has in use, it is not.
func (v *sandboxView) memoryIsNearlyFull() bool {
	return nearlyFull(v.workstation.MemoryUsed, v.workstation.MemoryLimit)
}

// nearlyFull is whether used is memoryFull hundredths of limit, or more:
// never, of a limit that is not known.
func nearlyFull(used, limit uint64) bool {
	// Round the threshold up to a whole byte. Divide before multiplying
	// so even the largest reported memory limit fits in uint64.
	threshold := limit/100*memoryFull + (limit%100*memoryFull+99)/100
	return limit > 0 && used >= threshold
}

// showLabel is what the Header control that opens a pack's browser is called.
func showLabel(m pack.Manifest) string { return "Show " + m.Title }

// cannotShowBrowser says why the Header control cannot open a pack's browser
// now, in the app's own words: empty where it can. When the standalone
// Viewport window already shows this sandbox, the control stays enabled to
// focus it.
func (v *sandboxView) cannotShowBrowser(m pack.Manifest) string {
	if v.d.viewportShowing(v.id) {
		return ""
	}
	switch {
	case !v.daemonReady(m.Name):
		return m.Title + " is not ready yet"
	case v.memoryIsNearlyFull():
		return memoryIsFull
	}
	return ""
}

// copiedFor is how long a Pane's strip says that a link was copied.
var copiedFor = 2 * time.Second

// copiedSays is what a Pane's strip says while a link clicked in it was
// copied to this Mac's clipboard: the app's own word, and nothing of
// the link.
const copiedSays = "Copied"

// copyLink puts the address of a link clicked in a Pane on this Mac's
// clipboard, by its user's click, and has the Pane's strip say so for a
// moment. Nothing on this Mac opens it.
func (v *sandboxView) copyLink(p *pane, link string) {
	d := v.d
	d.writeClipboard(link)
	if p == nil {
		return
	}
	p.copied++
	said := p.copied
	d.touch()
	time.AfterFunc(copiedFor, func() {
		d.update(func() {
			if p.copied == said {
				p.copied = 0
			}
		})
	})
}
