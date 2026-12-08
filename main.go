// Command zeolite is the zeolite desktop app: it creates, configures and
// monitors Docker sandboxes for AI agents.
package main

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/configstore"
	"zeolite/internal/dashboard"
	"zeolite/internal/hosttool"
	"zeolite/internal/orchestrator"
	"zeolite/internal/pack"
	"zeolite/internal/palette"
	"zeolite/internal/sandbox"
	"zeolite/internal/sharedfolder"
)

// appDirs are the directories on this Mac where one instance of the app
// keeps its data, Shared Folders and Host Tools.
type appDirs struct {
	data         string
	sharedFolder string
	hostTool     string
}

// dataDirPath returns the app's data directory and whether it came from
// ZEOLITE_DATA_DIR. Setting ZEOLITE_DATA_DIR gives a run its own saved
// configs, Shared Folders, Host Tools, single-instance lock, and
// instance key (scoping its containers and Backstop helper in the VM;
// the kernel Backstop table itself is shared across the VM). It makes
// nothing and changes nothing there.
func dataDirPath() (dir string, custom bool, err error) {
	if dir := os.Getenv("ZEOLITE_DATA_DIR"); dir != "" {
		return dir, true, nil
	}
	dir, err = configstore.Dir()
	return dir, false, err
}

// dataDir prepares the app's data directory for the user alone, tells
// the UI toolkit to keep its data in the same place, and returns the
// directories for this instance.
func dataDir() (appDirs, error) {
	dir, custom, err := dataDirPath()
	if err != nil {
		return appDirs{}, err
	}
	mygo.App.SetName(configstore.DirName)
	mygo.App.SetPath(mygo.PathUserData, dir)
	if err := configstore.Secure(dir); err != nil {
		return appDirs{}, err
	}
	dirs := appDirs{
		data:         dir,
		sharedFolder: sharedfolder.DefaultRoot,
		hostTool:     hosttool.DefaultRoot,
	}
	if custom {
		dirs.sharedFolder = filepath.Join(dir, filepath.Base(sharedfolder.DefaultRoot))
		dirs.hostTool = filepath.Join(dir, filepath.Base(hosttool.DefaultRoot))
	}
	return dirs, nil
}

// instanceLockFile is the flock file inside an instance's data
// directory that keeps two GUI instances from sharing one directory.
const instanceLockFile = "zeolite.lock"

// acquireInstanceLock takes a non-blocking exclusive flock on a lock
// file inside dir so a second GUI instance on the same data directory
// exits cleanly instead of racing on sandboxes.json or touching the
// first instance's containers. The kernel releases the lock if the
// process exits or crashes.
func acquireInstanceLock(dir string) (release func(), alreadyRunning bool, err error) {
	path := filepath.Join(dir, instanceLockFile)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, true, nil
		}
		return nil, false, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, false, nil
}

// updateQueue batches sandbox updates onto the UI thread behind a
// single pending dispatch at a time so a burst of workstation reports
// cannot flood the UI queue. Repeated WorkstationStatus updates for a
// sandbox coalesce to the latest one, while every distinct MCPCall and
// every Status, Gate and Hand update is preserved in order.
type updateQueue struct {
	dispatch func(func()) bool
	apply    func(sandbox.Update)

	mu        sync.Mutex
	scheduled bool
	pending   []sandbox.Update
	wsIndex   map[string]int
}

func newUpdateQueue(dispatch func(func()) bool, apply func(sandbox.Update)) *updateQueue {
	return &updateQueue{
		dispatch: dispatch,
		apply:    apply,
		wsIndex:  map[string]int{},
	}
}

func (q *updateQueue) push(u sandbox.Update) {
	q.mu.Lock()
	if u.Workstation != nil {
		if idx, ok := q.wsIndex[u.SandboxID]; ok {
			q.pending[idx] = u
		} else {
			q.wsIndex[u.SandboxID] = len(q.pending)
			q.pending = append(q.pending, u)
		}
	} else {
		if u.Status != nil {
			delete(q.wsIndex, u.SandboxID)
		}
		q.pending = append(q.pending, u)
	}
	if q.scheduled {
		q.mu.Unlock()
		return
	}
	q.scheduled = true
	q.mu.Unlock()
	if !q.dispatch(q.flush) {
		q.mu.Lock()
		q.scheduled = false
		clear(q.pending)
		q.pending = q.pending[:0]
		clear(q.wsIndex)
		q.mu.Unlock()
	}
}

func (q *updateQueue) flush() {
	q.mu.Lock()
	batch := q.pending
	q.pending = nil
	clear(q.wsIndex)
	q.scheduled = false
	q.mu.Unlock()
	for _, u := range batch {
		q.apply(u)
	}
}

// windowOptions are the options of the app's main dashboard window. Its look
// is the dashboard's: dark, with the window's controls set in the header the
// dashboard draws, and the palette's background until the first frame.
func windowOptions(content mygo.Content) mygo.WindowOptions {
	return mygo.WindowOptions{
		Title:           "zeolite",
		Width:           1280,
		Height:          860,
		MinWidth:        dashboard.MinWindowWidth,
		MinHeight:       dashboard.MinWindowHeight,
		StateKey:        "dashboard",
		TitleBarStyle:   mygo.TitleBarHiddenInset,
		BackgroundColor: palette.Background,
		Content:         content,
	}
}

// viewportWindowOptions are the options of the app's single standalone
// Viewport window. Closing it destroys the window and stops its streams
// while leaving the sandbox's Browser Tabs open.
func viewportWindowOptions(title string, content mygo.Content) mygo.WindowOptions {
	return mygo.WindowOptions{
		Title:           title,
		Width:           dashboard.DefaultViewportWidth,
		Height:          dashboard.DefaultViewportHeight,
		MinWidth:        dashboard.MinViewportWidth,
		MinHeight:       dashboard.MinViewportHeight,
		StateKey:        "browser",
		TitleBarStyle:   mygo.TitleBarHiddenInset,
		BackgroundColor: palette.Background,
		Content:         content,
	}
}

// menu is the app's menu bar: the app's own menu, Edit and Window. There
// is no File menu: its Close Window takes Cmd+W, and closing the window
// puts every terminal out of sight while the sandboxes run on.
func menu() []*mygo.MenuItem {
	return []*mygo.MenuItem{
		{Role: mygo.RoleAppMenu},
		{Role: mygo.RoleEditMenu},
		{Role: mygo.RoleWindowMenu},
	}
}

// windowCloser answers a close of the app's one window. The sandboxes run
// through the app's process: their heartbeats, their Packets, their
// Carriers and their Links. So a close that is not a quit's hides the
// window and keeps the app, whose Dock icon brings the window back; a
// quit closes it, and stops every sandbox.
type windowCloser struct {
	// quitting is whether a quit is under way: it closes every window,
	// and asks each as a click on its close button does.
	quitting bool
	// hide puts the window out of sight.
	hide func()
}

// closing is asked when the window is about to close: it refuses, and
// hides the window, unless the app is quitting.
func (k *windowCloser) closing(e *mygo.CloseEvent) {
	if k.quitting {
		return
	}
	e.PreventDefault()
	k.hide()
}

// hideWindow puts the window out of sight. One in full screen leaves it
// first: hidden there, it would leave its user before an empty Space.
func hideWindow(win *mygo.Window) {
	if !win.IsFullScreen() {
		win.Hide()
		return
	}
	var off func()
	off = win.OnLeaveFullScreen(func() {
		off()
		win.Hide()
	})
	win.SetFullScreen(false)
}

// minimumSizer makes a window no smaller than a size: the least it may be
// from then on, and its size now where that is less. The system keeps a
// window from being made smaller than its least, and leaves one that is
// smaller already as it is.
type minimumSizer interface {
	SetMinimumSize(width, height int)
	Size() (width, height int)
	SetSize(width, height int)
}

// keepNoSmaller makes a window no smaller than a width and a height,
// which the dashboard says its page needs.
func keepNoSmaller(win minimumSizer, width, height int) {
	win.SetMinimumSize(width, height)
	if w, h := win.Size(); w < width || h < height {
		win.SetSize(max(w, width), max(h, height))
	}
}

func main() {
	// Started by an ACP client in an agent's place, the program is a
	// sandbox's ACP Bridge: it is that and nothing of the app, before
	// anything of the window is asked for.
	if len(os.Args) > 1 && os.Args[1] == acpBridgeCommand {
		os.Exit(acpBridge(os.Args[2:], os.Stdin, os.Stdout, os.Stderr))
	}

	dirs, err := dataDir()
	if err != nil {
		log.Fatal(err)
	}
	releaseLock, alreadyRunning, err := acquireInstanceLock(dirs.data)
	if err != nil {
		log.Fatal(err)
	}
	if alreadyRunning {
		log.Println("another zeolite instance is already running for", dirs.data)
		return
	}
	defer releaseLock()

	// The window is dark whatever the system's appearance is: its colors
	// are the palette's.
	mygo.Theme.SetSource(mygo.ThemeDark)

	catalog, err := pack.NewCatalog()
	if err != nil {
		log.Fatal(err)
	}
	for _, err := range catalog.LoadDir(filepath.Join(dirs.data, "packs")) {
		log.Println("a Capability Pack was left out:", err)
	}

	// Until the window exists there is nowhere to send news.
	var win atomic.Pointer[mygo.Window]
	var board *dashboard.Dashboard
	dispatch := func(fn func()) bool {
		if w := win.Load(); w != nil {
			w.Update(fn)
			return true
		}
		return false
	}
	onMain := func(fn func()) { dispatch(fn) }
	updates := newUpdateQueue(dispatch, func(u sandbox.Update) { board.Apply(u) })
	// While a sandbox is starting or runs, this Mac does not sleep by
	// itself: its display may turn off, and its lid still puts it to
	// sleep.
	stay := newAwake(func() func() { return mygo.Power.KeepAwake("A sandbox is running", false) })
	go stay.run()
	b := newBackend(dirs.data, dirs.sharedFolder, dirs.hostTool, orchestrator.InstanceForDir(dirs.data), catalog, func(u sandbox.Update) {
		stay.note(u)
		updates.push(u)
	})
	b.onRuntimeChange = func() {
		dispatch(board.NotifyRuntimeChange)
	}
	configs, err := b.store.Load()
	if err != nil {
		b.runtime.ConfigProblem = "The saved sandboxes could not be read: " + err.Error()
		log.Println(b.runtime.ConfigProblem)
	}
	board = dashboard.New(b, configs, onMain, func(width, height int) {
		if w := win.Load(); w != nil {
			keepNoSmaller(w, width, height)
		}
	})
	board.ShowOpening()

	mygo.App.WhenReady(func() {
		// Report a missing terminal library before any window shows.
		if err := terminal.Load(); err != nil {
			log.Println("the terminal's library did not load:", err)
		}
		mygo.App.SetMenu(mygo.NewMenu(menu()))
		w := mygo.NewWindow(windowOptions(ui.View(board.View)))
		win.Store(w)
		// Closing the window hides it, and the sandboxes run on: only a
		// quit closes it. The Dock icon shows it again.
		closer := &windowCloser{hide: func() { hideWindow(w) }}
		mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) { closer.quitting = true })
		mygo.App.OnQuitCanceled(func() { closer.quitting = false })
		w.OnClose(closer.closing)
		board.SetViewportOpener(func(title string, view func(), onClosed func()) dashboard.ViewportWindow {
			vw := mygo.NewWindow(viewportWindowOptions(title, ui.View(view)))
			vw.OnClosed(onClosed)
			return vw
		})
		mygo.App.OnActivate(func(hasVisibleWindows bool) {
			if !hasVisibleWindows || !w.IsVisible() {
				w.Show()
			}
		})
		// Heartbeats must keep their pace while the window is covered or
		// minimized: macOS would otherwise slow the app's timers, and
		// every gate would lock for want of them.
		mygo.Power.KeepRunning("Keeping the sandboxes' gates open")
		// Lock every gate before the Mac sleeps, as it still does when
		// its lid is closed: it may wake on another network, before a
		// Host Condition is looked at again.
		mygo.Power.OnSuspend(func() { b.setSuspended(true) })
		mygo.Power.OnResume(func() { b.setSuspended(false) })
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			b.connect(ctx)
		}()
	})
	err = mygo.App.Run()
	board.Close()
	b.close()
	if err != nil {
		log.Fatal(err)
	}
}
