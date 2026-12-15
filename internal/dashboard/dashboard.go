// Package dashboard is the app's window: MyGo views and the state they
// show. It is the only package, with the main package, that imports MyGo.
package dashboard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/egoist/mygo/plugins/terminal"
	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
)

// Dashboard is the state of the window. It belongs to the main thread:
// whatever else changes it does so inside the function given to update.
type Dashboard struct {
	backend Backend
	// update runs a function on the main thread and marks the dashboard
	// changed, as mygo.Window.Update does. post runs on the main thread
	// without bumping rev (used for window minimum-size notifications).
	update func(func())
	post   func(func())
	// setMinimum makes the window no smaller than a width and a height,
	// as the main package does, and minimum is what it was last told.
	setMinimum func(width, height int)
	minimum    [2]int
	// ctx is the window's context, taken when it is built, by which a link
	// and what is selected in a page reach this Mac's clipboard.
	ctx *ui.Context

	configs []sandbox.Config
	// saves holds the latest pending snapshot. Only the UI thread sends or closes it.
	saves       chan saveRequest
	savesDone   chan struct{}
	saveSeq     atomic.Uint64
	saveMu      sync.Mutex
	saveCond    *sync.Cond
	savedSeq    uint64
	savedErr    error
	savesClosed bool
	views       map[string]*sandboxView
	// selected is what the page shows: the ID of a sandbox, or the key
	// of a Shared Folder.
	selected *ui.Signal[string]

	// folders are the Shared Folders on this Mac's disk, by name, as the
	// backend last listed them, and folderViews what the dashboard holds
	// for each Shared Folder it has shown.
	folders     []string
	folderViews map[string]*sharedFolderView
	// newTerminal makes a session's terminal: terminal.New. A test puts
	// another in its place.
	newTerminal func(terminal.Options) (*terminal.Terminal, error)
	// foldersAsked is whether the backend was asked for them yet: it is
	// asked once the window builds its first frame, when there is
	// somewhere for the answer to go.
	foldersAsked bool
	// applications are the folders of this Mac's /Applications as last
	// listed off the main thread.
	applications     *ui.Signal[[]string]
	applicationsBusy bool
	applicationsAt   time.Time

	sidebarWidth   *ui.Signal[float32]
	saveProblem    string
	foldersProblem string
	// destroyingID is the ID of the sandbox whose Destroy confirmation
	// alert is open, empty when none is open.
	destroyingID   string
	destroyingOpen *ui.Signal[bool]
	// opening is the Opening while the window shows it, and nil once it
	// gave way to the page.
	opening *ui.Signal[*opening]
	// openViewportWindow opens the app's single standalone Viewport window.
	openViewportWindow func(title string, view func(), onClosed func()) ViewportWindow
	// viewport is the open standalone Viewport window, or nil when closed.
	viewport *viewportWindow
	// rev increments whenever non-signal dashboard state changes.
	rev *ui.Signal[uint64]
}

// New returns a dashboard of the saved configs. update is how goroutines
// reach the main thread: mygo.Window.Update, once the window exists.
// setMinimum is told the smallest the window may be, whenever that
// changes: a page with divided Panes may need more than MinWindowWidth
// by MinWindowHeight.
func New(backend Backend, configs []sandbox.Config, update func(func()), setMinimum func(width, height int)) *Dashboard {
	d := &Dashboard{
		backend:        backend,
		post:           update,
		setMinimum:     setMinimum,
		minimum:        [2]int{MinWindowWidth, MinWindowHeight},
		configs:        configs,
		views:          map[string]*sandboxView{},
		folderViews:    map[string]*sharedFolderView{},
		newTerminal:    terminal.New,
		selected:       ui.NewSignal(""),
		applications:   ui.NewSignalFunc[[]string](nil, slices.Equal),
		sidebarWidth:   ui.NewSignal[float32](sidebarWidth),
		destroyingOpen: ui.NewSignal(false),
		opening:        ui.NewSignal[*opening](nil),
		rev:            ui.NewSignal[uint64](0),
	}
	d.saveCond = sync.NewCond(&d.saveMu)
	d.update = func(fn func()) {
		update(func() {
			if fn != nil {
				fn()
			}
			d.touch()
		})
	}
	if len(configs) > 0 {
		d.selected.Set(configs[0].ID)
	}
	return d
}

// SetViewportOpener sets how the dashboard creates its single standalone
// Viewport window. main wires it to mygo.NewWindow; tests wire it to a
// second ui.Tester.
func (d *Dashboard) SetViewportOpener(fn func(title string, view func(), onClosed func()) ViewportWindow) {
	d.openViewportWindow = fn
}

// touch wakes reactive bindings that read dashboard model state.
func (d *Dashboard) touch() {
	d.rev.Set(d.rev.Peek() + 1)
}

// NotifyRuntimeChange wakes the view after Backend.Runtime changes.
// It must be called on the main thread.
func (d *Dashboard) NotifyRuntimeChange() {
	d.touch()
}

// writeClipboard puts text on the system clipboard when the window context
// has been attached.
func (d *Dashboard) writeClipboard(text string) {
	if d.ctx != nil {
		d.ctx.WriteClipboard(text)
	}
}

// askDestroy opens the Destroy confirmation alert for id.
func (d *Dashboard) askDestroy(id string) {
	d.destroyingID = id
	d.destroyingOpen.Set(true)
	d.touch()
}

// Apply takes news of a sandbox. It must be called on the main thread.
func (d *Dashboard) Apply(u sandbox.Update) {
	v := d.view(u.SandboxID)
	if v == nil {
		return
	}
	defer func() {
		d.syncViewport()
		d.touch()
	}()
	switch {
	case u.Status != nil:
		if v.stopping && (running(u.Status.State) || u.Status.State == sandbox.StateStarting) {
			return
		}
		if u.Status.State != sandbox.StateError {
			v.stopFailed = false
		}
		was := running(v.status.State)
		v.status = *u.Status
		switch {
		case !running(v.status.State):
			v.closeLive()
			// A sandbox that stopped shows its Setup, and its Panes at
			// its next start. One that is being started again shows what
			// whoever starts it said.
			if !v.busy && v.status.State != sandbox.StateStarting {
				v.showSetup = false
			}
		case !was:
			// A workstation that just started gets its first Pane: a
			// login shell.
			v.openFirstPane()
		}
	case u.Gate != nil:
		v.gate = *u.Gate
		v.sawExit(u.Gate.Interface, u.Gate.ExitAddress)
	case u.Workstation != nil:
		v.workstation = *u.Workstation
		v.sessionFacts(u.Workstation.Sessions)
	case u.Hand != nil:
		v.raised(u.Hand.Session)
	case u.MCPCall != nil:
		v.mcpCalls = append(v.mcpCalls, *u.MCPCall)
		if drop := len(v.mcpCalls) - maxMCPCalls; drop > 0 {
			copy(v.mcpCalls, v.mcpCalls[drop:])
			clear(v.mcpCalls[maxMCPCalls:])
			v.mcpCalls = v.mcpCalls[:maxMCPCalls]
		}
	}
}

// Close ends what the dashboard holds open: Terminal Sessions and
// Viewport Streams. It waits for the latest config save to finish.
func (d *Dashboard) Close() {
	for _, v := range d.views {
		v.cancelRun()
	}
	if d.saves != nil {
		close(d.saves)
		<-d.savesDone
		d.saves = nil
	}
	d.closeViewportWindow()
	for _, v := range d.views {
		v.closeLive()
	}
}

// maxMCPCalls is how many MCP calls of a sandbox are kept to show.
const maxMCPCalls = 2000

// running reports whether a sandbox in this state has a workstation.
func running(s sandbox.State) bool {
	switch s {
	case sandbox.StateGateOpen, sandbox.StateGateLocked:
		return true
	}
	return false
}

func (d *Dashboard) config(id string) *sandbox.Config {
	for i := range d.configs {
		if d.configs[i].ID == id {
			return &d.configs[i]
		}
	}
	return nil
}

// view returns the view of a sandbox, making it when the sandbox exists
// and has none yet.
func (d *Dashboard) view(id string) *sandboxView {
	if v, ok := d.views[id]; ok {
		return v
	}
	cfg := d.config(id)
	if cfg == nil {
		return nil
	}
	v := newSandboxView(d, *cfg)
	d.views[id] = v
	return v
}

func newID() string {
	raw := make([]byte, 5)
	rand.Read(raw)
	return "s" + hex.EncodeToString(raw)
}

type saveRequest struct {
	seq     uint64
	configs []sandbox.Config
}

// save writes the configs, and shows what went wrong if it could not.
// It returns the sequence number of the queued snapshot so a sandbox
// view only confirms "Saved." once a snapshot at or after it persists.
func (d *Dashboard) save() uint64 {
	configs := make([]sandbox.Config, len(d.configs))
	for i, cfg := range d.configs {
		configs[i] = copyConfig(cfg)
	}
	if d.saves == nil {
		d.saveMu.Lock()
		d.savesClosed = false
		d.saveMu.Unlock()
		d.saves = make(chan saveRequest, 1)
		d.savesDone = make(chan struct{})
		go d.writeConfigs(d.saves, d.savesDone)
	}
	seq := d.saveSeq.Add(1)
	// Replace any snapshot that the writer has not started.
	select {
	case <-d.saves:
	default:
	}
	d.saves <- saveRequest{seq: seq, configs: configs}
	return seq
}

func (d *Dashboard) writeConfigs(saves <-chan saveRequest, done chan<- struct{}) {
	defer func() {
		d.saveMu.Lock()
		d.savesClosed = true
		d.saveCond.Broadcast()
		d.saveMu.Unlock()
		close(done)
	}()
	for req := range saves {
		err := d.backend.Save(req.configs)
		d.saveMu.Lock()
		d.savedSeq = req.seq
		d.savedErr = err
		d.saveCond.Broadcast()
		d.saveMu.Unlock()
		d.update(func() {
			if err != nil {
				d.saveProblem = "Saving the sandboxes failed: " + err.Error()
				for _, v := range d.views {
					if v.pendingSave <= req.seq {
						v.pendingSave = 0
					}
					v.saved = false
				}
				return
			}
			d.saveProblem = ""
			for _, v := range d.views {
				if v.pendingSave > 0 && v.pendingSave <= req.seq {
					v.pendingSave = 0
					v.saved = true
				}
				if v.needSaveSeq > 0 && v.needSaveSeq <= req.seq {
					v.needSaveSeq = 0
				}
			}
		})
	}
}

// awaitSave waits until the background config saver has persisted a snapshot
// at or after seq, returning any save error or ctx cancellation.
func (d *Dashboard) awaitSave(ctx context.Context, seq uint64) error {
	if seq == 0 {
		return nil
	}
	stop := context.AfterFunc(ctx, func() {
		d.saveMu.Lock()
		d.saveCond.Broadcast()
		d.saveMu.Unlock()
	})
	defer stop()

	d.saveMu.Lock()
	defer d.saveMu.Unlock()
	for d.savedSeq < seq && !d.savesClosed && ctx.Err() == nil {
		d.saveCond.Wait()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if d.savedSeq < seq {
		return errors.New("saving the sandboxes did not finish")
	}
	return d.savedErr
}

func copyConfig(cfg sandbox.Config) sandbox.Config {
	cfg.AllowedInterfaces = slices.Clone(cfg.AllowedInterfaces)
	for i := range cfg.AllowedInterfaces {
		ifc := &cfg.AllowedInterfaces[i]
		ifc.ExpectedExitAddresses = slices.Clone(ifc.ExpectedExitAddresses)
	}
	cfg.Gate.ProbeURLs = slices.Clone(cfg.Gate.ProbeURLs)
	cfg.HostConditions = slices.Clone(cfg.HostConditions)
	cfg.HostTools.Applications = slices.Clone(cfg.HostTools.Applications)
	return cfg
}

// named is whether a sandbox other than the one with the ID except has
// this name, whatever its letters' case: two Cards with one name could
// not be told apart.
func (d *Dashboard) named(name, except string) bool {
	for _, cfg := range d.configs {
		if cfg.ID != except && strings.EqualFold(strings.TrimSpace(cfg.Name), strings.TrimSpace(name)) {
			return true
		}
	}
	return false
}

// freeName is a name no sandbox has: the first of name(1), name(2), …
func (d *Dashboard) freeName(name func(n int) string) string {
	for n := 1; ; n++ {
		if candidate := name(n); !d.named(candidate, "") {
			return candidate
		}
	}
}

// nameErrors is what is wrong with a sandbox's name beside the others:
// another sandbox has it.
func (d *Dashboard) nameErrors(cfg sandbox.Config) []sandbox.FieldError {
	if d.named(cfg.Name, cfg.ID) {
		return []sandbox.FieldError{{Field: sandbox.FieldName, Message: "Another sandbox has this name"}}
	}
	return nil
}

// create adds a sandbox with the defaults and shows it: its Setup.
func (d *Dashboard) create() {
	if d.backend.Runtime().ConfigProblem != "" {
		return
	}
	cfg := sandbox.NewConfig(newID(), d.freeName(func(n int) string { return fmt.Sprintf("Sandbox %d", n) }))
	d.configs = append(d.configs, cfg)
	d.selected.Set(cfg.ID)
	d.view(cfg.ID).needSaveSeq = d.save()
	d.touch()
}

// applicationsEvery is how long the dashboard keeps a listing of this
// Mac's /Applications before refreshing it off the main thread.
const applicationsEvery = 5 * time.Second

// listApplications asks the backend for the folders in /Applications
// off the main thread.
func (d *Dashboard) listApplications() {
	if d.applicationsBusy {
		return
	}
	d.applicationsBusy = true
	go func() {
		names := d.backend.Applications()
		d.update(func() {
			d.applications.Set(names)
			d.applicationsBusy = false
			d.applicationsAt = time.Now()
		})
	}()
}

// maybeListApplications refreshes /Applications if the listing is stale.
func (d *Dashboard) maybeListApplications() {
	if d.applicationsAt.IsZero() || time.Since(d.applicationsAt) >= applicationsEvery {
		d.listApplications()
	}
}

// clone adds a copy of a sandbox, stopped, under another name bounded
// to the sandbox name length limit.
func (d *Dashboard) clone(id string) {
	if d.backend.Runtime().ConfigProblem != "" {
		return
	}
	src := d.config(id)
	if src == nil {
		return
	}
	cfg := copyConfig(*src)
	cfg.ID = newID()
	const maxNameRunes = 64
	base := strings.TrimSpace(src.Name)
	cfg.Name = d.freeName(func(n int) string {
		suffix := " copy"
		if n > 1 {
			suffix = fmt.Sprintf(" copy %d", n)
		}
		keep := max(1, maxNameRunes-utf8.RuneCountInString(suffix))
		runes := []rune(base)
		if len(runes) > keep {
			runes = runes[:keep]
		}
		prefix := strings.TrimRight(string(runes), " \t")
		if prefix == "" {
			prefix = "Sandbox"
		}
		return prefix + suffix
	})
	d.configs = append(d.configs, cfg)
	d.selected.Set(cfg.ID)
	d.view(cfg.ID).needSaveSeq = d.save()
	d.touch()
}

// destroy stops a sandbox, deletes its Home and its Host Tool Scratch,
// and forgets it. A sandbox whose Home could not be deleted is not
// forgotten: its Home would be left in the VM, the agents' logins in
// it, with nothing to find it by. Nor is one whose Scratch could not be,
// nor one whose containers failed to stop. A Shared Folder it was given
// stays on this Mac: it is deleted from its own page, and by nothing else.
func (d *Dashboard) destroy(id string) {
	v := d.view(id)
	if v == nil || v.busy {
		return
	}
	v.cancelRun()
	v.busy = true
	v.stopping = true
	v.startSeq++
	v.closeLive()
	v.showSetup = false
	v.status = sandbox.Status{State: sandbox.StateStopped}
	d.touch()
	go func() {
		if err := d.backend.Stop(id); err != nil {
			d.update(func() {
				v.stopping = false
				v.busy = false
				v.stopFailed = true
				v.status = sandbox.Status{State: sandbox.StateError, Error: "Could not destroy sandbox: failed to stop it: " + err.Error()}
			})
			return
		}
		what := "Home"
		err := d.backend.RemoveHome(id)
		if err == nil {
			what = "Host Tool Scratch"
			err = d.backend.RemoveHostToolScratch(id)
		}
		d.update(func() {
			v.stopping = false
			v.busy = false
			v.stopFailed = false
			if err != nil {
				v.status = sandbox.Status{State: sandbox.StateError, Error: "Could not destroy sandbox: failed to delete " + what + ": " + err.Error()}
				return
			}
			delete(d.views, id)
			for i := range d.configs {
				if d.configs[i].ID == id {
					d.configs = append(d.configs[:i], d.configs[i+1:]...)
					break
				}
			}
			if d.selected.Peek() == id {
				d.selected.Set("")
			}
			d.save()
		})
	}()
}

// check saves a sandbox's Setup and starts the sandbox with its Setup
// still shown: its gate then says there whether the network is as
// required. A sandbox that runs already as its Setup has it goes on
// running.
func (d *Dashboard) check(id string) {
	v := d.view(id)
	if v == nil || v.busy || !v.save() {
		return
	}
	v.showSetup = true
	d.touch()
	d.run(id)
}

// start saves a sandbox's Setup and starts the sandbox, whose page then
// shows its Panes.
func (d *Dashboard) start(id string) {
	v := d.view(id)
	if v == nil || v.busy || !v.save() {
		return
	}
	v.showSetup = false
	d.touch()
	d.run(id)
}

// sameStart is whether two configs start the same sandbox.
func sameStart(a, b sandbox.Config) bool {
	// The display name belongs to the Card; it does not configure the workstation.
	a.Name, b.Name = "", ""
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && bytes.Equal(x, y)
}

// run has a sandbox running as its saved config has it. One that runs
// as that config has it already is not started again. One that runs
// otherwise is stopped first, since nothing of a running workstation is
// changed: not what it mounts, not what its gate expects.
func (d *Dashboard) run(id string) {
	v, cfg := d.view(id), d.config(id)
	if v == nil || cfg == nil || v.busy {
		return
	}
	if prob := d.backend.Runtime().ConfigProblem; prob != "" {
		v.status = sandbox.Status{State: sandbox.StateError, Error: prob}
		d.touch()
		return
	}
	if errs := d.backend.Validate(*cfg); len(errs) > 0 {
		v.status = sandbox.Status{State: sandbox.StateError, Error: "Setup has errors: " + errs[0].Message}
		v.errs = errs
		d.touch()
		return
	}
	live := v.live()
	wasLive := live || v.stopFailed
	if live && sameStart(v.running, *cfg) {
		return
	}
	v.cancelRun()
	runCtx, runCancel := context.WithCancel(context.Background())
	v.runCancel = runCancel
	needSave := v.needSaveSeq
	v.busy = true
	v.starting = true
	v.startSeq++
	seq := v.startSeq
	v.closeLive()
	v.status = sandbox.Status{State: sandbox.StateStarting}
	v.gate, v.workstation, v.mcpCalls = sandbox.GateTelemetry{}, sandbox.WorkstationStatus{}, nil
	v.running = copyConfig(*cfg)
	d.touch()
	started := copyConfig(*cfg)
	go func() {
		defer runCancel()
		if err := d.awaitSave(runCtx, needSave); err != nil {
			if runCtx.Err() != nil {
				return
			}
			d.update(func() {
				if v.startSeq != seq {
					return
				}
				v.runCancel = nil
				v.starting = false
				v.busy = false
				v.status = sandbox.Status{State: sandbox.StateError, Error: "Could not save sandbox config: " + err.Error()}
				v.showSetup = false
			})
			return
		}
		if runCtx.Err() != nil {
			return
		}
		if wasLive {
			if err := d.backend.Stop(id); err != nil {
				if runCtx.Err() != nil {
					return
				}
				d.update(func() {
					if v.startSeq != seq {
						return
					}
					v.runCancel = nil
					v.starting = false
					v.busy = false
					v.stopFailed = true
					v.status = sandbox.Status{State: sandbox.StateError, Error: "Could not stop sandbox before restart: " + err.Error()}
					v.showSetup = false
				})
				return
			}
		}
		if runCtx.Err() != nil {
			return
		}
		stopWatch := context.AfterFunc(runCtx, func() {
			_ = d.backend.Stop(id)
		})
		err := d.backend.Start(started)
		if !stopWatch() {
			if err == nil {
				_ = d.backend.Stop(id)
			}
			return
		}
		d.update(func() {
			if v.startSeq != seq {
				return
			}
			v.runCancel = nil
			v.starting = false
			v.busy = false
			v.stopFailed = false
			if err != nil {
				v.status = sandbox.Status{State: sandbox.StateError, Error: err.Error()}
				v.showSetup = false
			}
		})
		if err == nil && started.SharedFolder != "" {
			// The start made the folder, where it was not there.
			d.listSharedFolders()
		}
	}()
}

// stop stops a sandbox, including one whose start is still in flight or
// whose previous stop failed.
func (d *Dashboard) stop(id string) {
	v := d.view(id)
	if v == nil || (v.busy && !v.starting) || v.stopping {
		return
	}
	if !v.live() && !v.stopFailed {
		return
	}
	v.cancelRun()
	v.busy = true
	v.starting = false
	v.stopping = true
	v.startSeq++
	v.closeLive()
	v.showSetup = false
	v.status = sandbox.Status{State: sandbox.StateStopped}
	d.touch()
	go func() {
		err := d.backend.Stop(id)
		d.update(func() {
			v.stopping = false
			v.busy = false
			v.showSetup = false
			if err != nil {
				v.stopFailed = true
				v.status = sandbox.Status{State: sandbox.StateError, Error: "Could not stop sandbox: " + err.Error()}
				return
			}
			v.stopFailed = false
			v.status = sandbox.Status{State: sandbox.StateStopped}
		})
	}()
}

// View builds the window's interface from the state.
func (d *Dashboard) View() {
	c := ui.Current()
	c.SetTheme(windowTheme)
	d.ctx = c
	if !d.foldersAsked {
		d.foldersAsked = true
		d.listSharedFolders()
	}

	ui.Watch(func() struct {
		opening bool
		sel     string
		side    float32
		size    ui.Size
		rev     uint64
	} {
		return struct {
			opening bool
			sel     string
			side    float32
			size    ui.Size
			rev     uint64
		}{
			opening: d.opening.Get() != nil,
			sel:     d.selected.Get(),
			side:    d.sidebarWidth.Get(),
			size:    c.Size().Get(),
			rev:     d.rev.Get(),
		}
	}, func(_, _ struct {
		opening bool
		sel     string
		side    float32
		size    ui.Size
		rev     uint64
	}) {
		d.fitWindow()
		c.Post(d.fitWindow)
	})

	ui.Show(func() bool { return d.opening.Get() != nil },
		func() { d.openingView() },
		func() { d.mainView() },
	)
}

func (d *Dashboard) mainView() {
	ui.Show(func() bool {
		d.rev.Get()
		return len(d.configs) == 0 && len(d.sharedFolderNames()) == 0
	},
		func() { d.emptyView() },
		func() { d.splitView() },
	)
}

func (d *Dashboard) splitView() {
	c := ui.Current()

	ui.Watch(func() struct {
		sel string
		rev uint64
	} {
		return struct {
			sel string
			rev uint64
		}{d.selected.Get(), d.rev.Get()}
	}, func(_, _ struct {
		sel string
		rev uint64
	}) {
		d.selectSomething(d.sharedFolderNames())
		if d.destroyingID != "" && d.config(d.destroyingID) == nil {
			d.destroyingID = ""
			d.destroyingOpen.Set(false)
		}
		d.syncViewport()
	})

	ui.Watch(func() struct {
		sel    string
		hidden bool
		active bool
		rev    uint64
	} {
		return struct {
			sel    string
			hidden bool
			active bool
			rev    uint64
		}{d.selected.Get(), c.WindowHidden().Get(), c.WindowActive().Get(), d.rev.Get()}
	}, func(st, _ struct {
		sel    string
		hidden bool
		active bool
		rev    uint64
	}) {
		if !st.hidden && st.active {
			d.see()
		}
	})

	ui.Watch(d.destroyingOpen.Get, func(open, _ bool) {
		if !open {
			d.destroyingID = ""
		}
	})

	sp := ui.Split(d.sidebarWidth, d.sidebarView, d.pageView)
	sp.Style(s.Width(s.Fill), s.Height(s.Fill))

	// The sidebar keeps its bounds, whatever its edge was dragged to and
	// however the window was resized since: the width is written back, so
	// that the divider stops where the sidebar does.
	ui.Watch(func() struct {
		width  float32
		window float32
		bar    ui.TitleBar
		sel    string
		rev    uint64
	} {
		return struct {
			width  float32
			window float32
			bar    ui.TitleBar
			sel    string
			rev    uint64
		}{
			width:  d.sidebarWidth.Get(),
			window: c.Size().Get().Width,
			bar:    c.TitleBar().Get(),
			sel:    d.selected.Get(),
			rev:    d.rev.Get(),
		}
	}, func(st, _ struct {
		width  float32
		window float32
		bar    ui.TitleBar
		sel    string
		rev    uint64
	}) {
		least := sidebarLeast(st.bar)
		page, _ := d.panesNeed()
		firstMax := max(min(st.window*sidebarShare, st.window-1-page), least)
		if st.window > 0 {
			sp.Limits(ui.SplitLimits{FirstMin: least, FirstMax: firstMax, SecondMin: page})
			if fitted := fitSidebar(st.width, st.window, least, page); fitted != st.width {
				d.sidebarWidth.Set(fitted)
			}
		}
	})

	ui.AlertDialog(
		d.destroyingOpen,
		func() string {
			d.rev.Get()
			if cfg := d.config(d.destroyingID); cfg != nil {
				return fmt.Sprintf("Destroy “%s”?", cfg.Name)
			}
			return ""
		},
		func() string {
			d.rev.Get()
			cfg := d.config(d.destroyingID)
			if cfg == nil {
				return ""
			}
			consequence := "Deletes this sandbox’s Setup and Home (/workspace), including installed agents and logins."
			if cfg.HostTools.Enabled {
				consequence += " Host Tool Scratch will also be deleted."
			}
			if cfg.SharedFolder != "" {
				consequence += fmt.Sprintf(" Shared Folder “%s” will be kept.", cfg.SharedFolder)
			}
			return consequence
		},
		ui.AlertButton{Label: "Cancel"},
		ui.AlertButton{Label: "Destroy", Destructive: true, OnClick: func() {
			id := d.destroyingID
			d.destroyingID = ""
			if id != "" {
				d.destroy(id)
			}
		}},
	)
}

func (d *Dashboard) pageView() {
	ui.DynamicOn(func() string {
		sel := d.selected.Get()
		d.rev.Get()
		if name, ok := sharedFolderOf(sel); ok {
			if slices.Contains(d.sharedFolderNames(), name) {
				return sel
			}
			return ""
		}
		if d.config(sel) != nil {
			return sel
		}
		return ""
	}, func(sel string) {
		if name, ok := sharedFolderOf(sel); ok {
			d.folderView(name).view()
		} else if selected := d.view(sel); selected != nil {
			selected.view()
		}
	})
}

// panesNeed is the least room the Panes of the page shown take, where
// the page shows Panes: nothing otherwise.
func (d *Dashboard) panesNeed() (width, height float32) {
	if d.opening.Peek() != nil {
		return 0, 0
	}
	if v := d.views[d.selected.Peek()]; v != nil && v.panesShown() {
		return v.root.needs(nil, false)
	}
	return 0, 0
}

// windowNeeds is the smallest the window may be for the page it shows:
// what stands around the Panes, as it was last laid out, and what the
// Panes need. A page that shows no Panes, and one whose Panes were not
// laid out yet, needs the window's own least.
func (d *Dashboard) windowNeeds() [2]int {
	least := [2]int{MinWindowWidth, MinWindowHeight}
	width, height := d.panesNeed()
	v := d.views[d.selected.Peek()]
	if width == 0 || v == nil {
		return least
	}
	room := v.roomBounds()
	if room.W <= 0 || room.H <= 0 {
		return least
	}
	// The Panes reach the window's right and lower edges: what stands
	// around them stands left of them and over them.
	return [2]int{
		max(least[0], int(math.Ceil(float64(room.X+width)))),
		max(least[1], int(math.Ceil(float64(room.Y+height)))),
	}
}

// fitWindow tells the main package the smallest the window may be,
// where that changed, once this build is over.
func (d *Dashboard) fitWindow() {
	needs := d.windowNeeds()
	if needs == d.minimum {
		return
	}
	d.minimum = needs
	if d.setMinimum != nil {
		d.post(func() { d.setMinimum(needs[0], needs[1]) })
	}
}

// see takes note of what the user looks at now, before anything of this
// frame is built: what is in sight needs them no longer.
func (d *Dashboard) see() {
	if v := d.views[d.selected.Peek()]; v != nil && v.see() {
		d.touch()
	}
}

// selectSomething makes the page show something that is there: the
// first sandbox, or else the first Shared Folder, where what was shown
// is gone.
func (d *Dashboard) selectSomething(folders []string) {
	sel := d.selected.Peek()
	if d.config(sel) != nil {
		return
	}
	if name, ok := sharedFolderOf(sel); ok && slices.Contains(folders, name) {
		return
	}
	switch {
	case len(d.configs) > 0:
		d.selected.Set(d.configs[0].ID)
	case len(folders) > 0:
		d.selected.Set(sharedFolderKey(folders[0]))
	}
}

func (d *Dashboard) emptyView() {
	t := windowTheme
	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill),
		s.Align(s.Center), s.Justify(s.Center),
		s.Gap(t.Space(2.5)),
	).DragWindow().Children(func() {
		ui.Text("No sandboxes yet").Style(s.FontSize(textNotice), s.FontWeight(s.Bold), s.Font(chromeFont))
		ui.Text("Create a sandbox to run agents in an isolated workstation behind a gate you configure.").
			Style(s.TextColor(t.TextMuted))
		d.runtimeBanner()
		ui.PrimaryButton("New Sandbox").Key("new-sandbox").OnClick(d.create)
	})
}

// banner says loudly that something is wrong.
func banner[T ui.StringValue](text T) {
	t := windowTheme
	ui.Row().Style(s.NoShrink(true), s.Padding(t.Space(2), t.Space(3)), s.Background(t.Danger)).Children(func() {
		ui.Text(text).Style(s.TextColor(onStatus))
	})
}

// runtimeBanner says, loudly, what is wrong where sandboxes run, and
// the last thing that went wrong outside any sandbox.
func (d *Dashboard) runtimeBanner() {
	ui.Show(func() bool { d.rev.Get(); return d.backend.Runtime().ConfigProblem != "" }, func() {
		banner(func() string { d.rev.Get(); return d.backend.Runtime().ConfigProblem })
	})
	ui.Show(func() bool { d.rev.Get(); return d.backend.Runtime().Problem != "" }, func() {
		banner(func() string { d.rev.Get(); return d.backend.Runtime().Problem })
	})
	ui.Show(func() bool { d.rev.Get(); return d.saveProblem != "" }, func() {
		banner(func() string { d.rev.Get(); return d.saveProblem })
	})
	ui.Show(func() bool { d.rev.Get(); return d.foldersProblem != "" }, func() {
		banner(func() string { d.rev.Get(); return d.foldersProblem })
	})
}
