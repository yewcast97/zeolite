package dashboard

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"image"
	"io"
	"math"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
	"zeolite/internal/viewport"
)

// fakeBackend stands in for Docker and the rest of the app.
type fakeBackend struct {
	mu      sync.Mutex
	saved   [][]sandbox.Config
	started []sandbox.Config
	stopped []string
	// folders are the Shared Folders on the disk, removed the ones that
	// were deleted, shown the ones shown in the Finder, and removeErr
	// what deleting one answers.
	folders []string
	// applications are the folders of this Mac's /Applications.
	applications []string
	removed      []string
	shown        []string
	removeErr    error
	showErr      error
	saveErr      error
	foldersErr   error
	// did is what was asked of the backend that changes something, in
	// order: "stop s1", "remove-home s1", "remove-scratch s1", "remove
	// research", "save".
	did      []string
	startErr error
	stopErr  error
	// homeErr is what deleting a sandbox's Home answers, and scratchErr
	// what deleting its Host Tool Scratch does.
	homeErr    error
	scratchErr error
	// tell, where a test sets it, is told that a sandbox stopped when
	// it is stopped, as the orchestrator tells the app: before Stop
	// returns.
	tell    func(sandbox.Update)
	runtime Runtime
	// conns are the Terminal Sessions that were opened, in order, and
	// openErr what opening one answers.
	conns          []*fakeConn
	openErr        error
	pastedImages   []fakePastedImage
	pastedFiles    []fakePastedFile
	pasteImageFn   func(sandboxID string, data []byte) (PastedImage, error)
	pasteFileFn    func(sandboxID, hostPath string) (PastedImage, error)
	pasteSeq       int
	streams        []*fakeStream
	// browserTabs are the default Browser Tabs when sandboxTabs has no entry
	// for a sandbox; browsers are the persistent BrowserConn instances opened;
	// links are "sandboxID address" for each NewTab call; closedTabs are tab
	// IDs passed to CloseTab. listed counts NextTabs deliveries. behind are
	// the Browser Tabs that stand behind another, by their IDs.
	browserTabs  []viewport.BrowserTab
	sandboxTabs  map[string][]viewport.BrowserTab
	browsers     []*fakeBrowserConn
	links        []string
	closedTabs   []string
	tabErr       error
	tabsErr      error
	openTabPause func()
	listed       int
	behind       map[string]bool
	ignoreFront  int
	// applications are what Applications() reports; appsPause, if set,
	// runs inside Applications() to verify it executes off the UI thread.
	appsPause func()
	// stopPause, if set, runs in Stop() before mutating state or emitting the
	// stopped update so tests can render frames while a stop is in flight.
	stopPause func()
	// savePause, if set, runs in Save() before recording or failing the write.
	savePause func()
	// selected is what the browser's page says is selected in it,
	// selectionErr is returned from Selection alongside selected,
	// framePause optionally blocks Next for a tab, and closeErr is what
	// closing a Browser Tab answers.
	selected     string
	selectionErr error
	framePause   func(tab string)
	closeErr     error
}

// Interfaces are the interfaces of the fake Mac.
func (b *fakeBackend) Interfaces() []Interface {
	return []Interface{
		{Name: "en0", Title: "Wi-Fi"},
		{Name: "utun4"},
		{Name: "en7", Title: "USB 10/100/1000 LAN"},
	}
}

func (b *fakeBackend) Validate(cfg sandbox.Config) []sandbox.FieldError {
	return cfg.Validate()
}

func (b *fakeBackend) Save(configs []sandbox.Config) error {
	b.mu.Lock()
	pause := b.savePause
	b.mu.Unlock()
	if pause != nil {
		pause()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.saveErr != nil {
		return b.saveErr
	}
	b.saved = append(b.saved, configs)
	b.did = append(b.did, "save")
	return nil
}

func (b *fakeBackend) Start(cfg sandbox.Config) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.started = append(b.started, cfg)
	// A start makes the Shared Folder the sandbox is given.
	if name := cfg.SharedFolder; name != "" && b.startErr == nil && !slices.Contains(b.folders, name) {
		b.folders = append(b.folders, name)
		slices.Sort(b.folders)
	}
	return b.startErr
}

func (b *fakeBackend) Stop(id string) error {
	b.mu.Lock()
	pause := b.stopPause
	b.mu.Unlock()
	if pause != nil {
		pause()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.stopped = append(b.stopped, id)
	b.did = append(b.did, "stop "+id)
	if b.stopErr != nil {
		if b.tell != nil {
			b.tell(sandbox.Update{SandboxID: id, Status: &sandbox.Status{State: sandbox.StateError, Error: b.stopErr.Error()}})
		}
		return b.stopErr
	}
	if b.tell != nil {
		b.tell(sandbox.Update{SandboxID: id, Status: &sandbox.Status{State: sandbox.StateStopped}})
	}
	return nil
}

func (b *fakeBackend) RemoveHome(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.did = append(b.did, "remove-home "+id)
	return b.homeErr
}

func (b *fakeBackend) RemoveHostToolScratch(id string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.did = append(b.did, "remove-scratch "+id)
	return b.scratchErr
}

func (b *fakeBackend) Applications() []string {
	b.mu.Lock()
	pause := b.appsPause
	b.mu.Unlock()
	if pause != nil {
		pause()
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.applications)
}

func (b *fakeBackend) SharedFolders() ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.foldersErr != nil {
		return nil, b.foldersErr
	}
	return append([]string(nil), b.folders...), nil
}

func (b *fakeBackend) RemoveSharedFolder(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.did = append(b.did, "remove "+name)
	if b.removeErr != nil {
		return b.removeErr
	}
	b.removed = append(b.removed, name)
	b.folders = slices.DeleteFunc(b.folders, func(other string) bool { return other == name })
	return nil
}

func (b *fakeBackend) ShowSharedFolder(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.shown = append(b.shown, name)
	return b.showErr
}

// wasShown and wasRemoved are the Shared Folders shown in the Finder
// and deleted, in order.
func (b *fakeBackend) wasShown() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.shown, " ")
}

func (b *fakeBackend) wasRemoved() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.removed, " ")
}

// done is what was asked of the backend after its first n askings.
func (b *fakeBackend) done(n int) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.did[n:]...)
}

// OpenTerminalSession starts a Terminal Session whose shell is the
// test: the connection is one of the fake's, which names the sandbox it
// was opened in, its source session (when forked), and has an ID of its own.
func (b *fakeBackend) OpenTerminalSession(sandboxID, fromSessionID string) (TerminalConn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openErr != nil {
		return nil, b.openErr
	}
	c := newFakeConn()
	c.sandbox, c.from, c.id = sandboxID, fromSessionID, "session-"+strconv.Itoa(len(b.conns)+1)
	b.conns = append(b.conns, c)
	return c, nil
}

type fakePastedImage struct {
	sandboxID string
	data      []byte
}

type fakePastedFile struct {
	sandboxID string
	hostPath  string
}

func (b *fakeBackend) PasteImage(sandboxID string, data []byte) (PastedImage, error) {
	b.mu.Lock()
	fn := b.pasteImageFn
	b.pastedImages = append(b.pastedImages, fakePastedImage{sandboxID: sandboxID, data: bytes.Clone(data)})
	b.pasteSeq++
	seq := b.pasteSeq
	b.mu.Unlock()
	if fn != nil {
		return fn(sandboxID, data)
	}
	mime, ext, ok := sandbox.DetectPasteImage(data)
	if !ok {
		return PastedImage{}, errors.New("not an image")
	}
	return PastedImage{
		Path: sandbox.PasteDir + "/image-" + strconv.Itoa(seq) + ext,
		MIME: mime,
		Data: bytes.Clone(data),
	}, nil
}

func (b *fakeBackend) PasteImageFile(sandboxID, hostPath string) (PastedImage, error) {
	b.mu.Lock()
	fn := b.pasteFileFn
	b.pastedFiles = append(b.pastedFiles, fakePastedFile{sandboxID: sandboxID, hostPath: hostPath})
	b.pasteSeq++
	seq := b.pasteSeq
	b.mu.Unlock()
	if fn != nil {
		return fn(sandboxID, hostPath)
	}
	ext := strings.ToLower(filepath.Ext(hostPath))
	if ext == ".jpeg" {
		ext = ".jpg"
	}
	return PastedImage{
		Path: sandbox.PasteDir + "/image-" + strconv.Itoa(seq) + ext,
		MIME: "image/png",
		Data: []byte("\x89PNG\r\n\x1a\nfrom-file"),
	}, nil
}

// opened are the Terminal Sessions that were opened so far, in order.
func (b *fakeBackend) opened() []*fakeConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]*fakeConn(nil), b.conns...)
}

func (b *fakeBackend) tabsForLocked(sandboxID string) []viewport.BrowserTab {
	if b.sandboxTabs != nil {
		if tabs, ok := b.sandboxTabs[sandboxID]; ok {
			return append([]viewport.BrowserTab(nil), tabs...)
		}
	}
	return append([]viewport.BrowserTab(nil), b.browserTabs...)
}

func (b *fakeBackend) setTabsForLocked(sandboxID string, tabs []viewport.BrowserTab) {
	if b.sandboxTabs != nil {
		if _, ok := b.sandboxTabs[sandboxID]; ok {
			b.sandboxTabs[sandboxID] = tabs
			return
		}
	}
	b.browserTabs = tabs
}

func (b *fakeBackend) notifyBrowsersLocked(sandboxID string) {
	for _, c := range b.browsers {
		if sandboxID == "" || c.sandboxID == sandboxID {
			select {
			case c.notify <- struct{}{}:
			default:
			}
		}
	}
}

func (b *fakeBackend) OpenBrowser(sandboxID string) (BrowserConn, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.tabsErr != nil {
		return nil, b.tabsErr
	}
	c := &fakeBrowserConn{
		sandboxID: sandboxID,
		backend:   b,
		notify:    make(chan struct{}, 1),
		closed:    make(chan struct{}),
	}
	c.notify <- struct{}{}
	b.browsers = append(b.browsers, c)
	return c, nil
}

func (b *fakeBackend) openedBrowsers() []*fakeBrowserConn {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]*fakeBrowserConn(nil), b.browsers...)
}

func (b *fakeBackend) OpenViewport(sandboxID, tab string) (ViewportStream, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tabs := b.tabsForLocked(sandboxID)
	if tab == "" && len(tabs) > 0 {
		tab = tabs[0].ID
	}
	s := &fakeStream{
		sandboxID: sandboxID,
		closed:    make(chan struct{}),
		behindCh:  make(chan struct{}, 1),
		tab:       tab,
		backend:   b,
	}
	b.streams = append(b.streams, s)
	return s, nil
}

// timesListed is how often NextTabs delivered a Browser Tab snapshot.
func (b *fakeBackend) timesListed() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.listed
}

// closedTabIDs returns the Browser Tab IDs requested to close, in order.
func (b *fakeBackend) closedTabIDs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.closedTabs...)
}

// putBehind says whether a Browser Tab stands behind another and signals
// open streams showing that tab.
func (b *fakeBackend) putBehind(tab string, behind bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.behind == nil {
		b.behind = map[string]bool{}
	}
	b.behind[tab] = behind
	for _, s := range b.streams {
		if s.tab == tab && s.behindCh != nil {
			select {
			case s.behindCh <- struct{}{}:
			default:
			}
		}
	}
}

// linksOpened are the sandboxes and addresses a Browser Tab was opened
// at, in order.
func (b *fakeBackend) linksOpened() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.links...)
}

// opens are the Viewport Streams that were opened so far, in order.
func (b *fakeBackend) opens() []*fakeStream {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]*fakeStream(nil), b.streams...)
}

// browse sets the default Browser Tabs and pushes an update to open browsers.
func (b *fakeBackend) browse(tabs ...viewport.BrowserTab) {
	b.mu.Lock()
	b.browserTabs = tabs
	b.notifyBrowsersLocked("")
	b.mu.Unlock()
}

// browseFor sets the Browser Tabs of one sandbox and notifies its open browsers.
func (b *fakeBackend) browseFor(sandboxID string, tabs ...viewport.BrowserTab) {
	b.mu.Lock()
	if b.sandboxTabs == nil {
		b.sandboxTabs = map[string][]viewport.BrowserTab{}
	}
	b.sandboxTabs[sandboxID] = tabs
	b.notifyBrowsersLocked(sandboxID)
	b.mu.Unlock()
}

type fakeBrowserConn struct {
	sandboxID string
	backend   *fakeBackend
	notify    chan struct{}
	closed    chan struct{}
	once      sync.Once
}

func (c *fakeBrowserConn) NextTabs(ctx context.Context) ([]viewport.BrowserTab, error) {
	select {
	case <-c.notify:
	case <-c.closed:
		return nil, errors.New("closed")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	c.backend.mu.Lock()
	defer c.backend.mu.Unlock()
	if c.backend.tabsErr != nil {
		return nil, c.backend.tabsErr
	}
	c.backend.listed++
	return c.backend.tabsForLocked(c.sandboxID), nil
}

func (c *fakeBrowserConn) NewTab(_ context.Context, address string) (string, error) {
	b := c.backend
	b.mu.Lock()
	b.links = append(b.links, c.sandboxID+" "+address)
	if b.tabErr != nil {
		err := b.tabErr
		b.mu.Unlock()
		return "", err
	}
	tab := viewport.BrowserTab{ID: "link" + strconv.Itoa(len(b.links)), Title: "Sign in", Address: address}
	tabs := append([]viewport.BrowserTab{tab}, b.tabsForLocked(c.sandboxID)...)
	b.setTabsForLocked(c.sandboxID, tabs)
	b.notifyBrowsersLocked(c.sandboxID)
	pause := b.openTabPause
	b.mu.Unlock()
	if pause != nil {
		pause()
	}
	return tab.ID, nil
}

func (c *fakeBrowserConn) CloseTab(_ context.Context, tabID string) error {
	b := c.backend
	b.mu.Lock()
	b.closedTabs = append(b.closedTabs, tabID)
	err := b.closeErr
	var toClose []*fakeStream
	if err == nil {
		tabs := slices.DeleteFunc(b.tabsForLocked(c.sandboxID), func(t viewport.BrowserTab) bool { return t.ID == tabID })
		b.setTabsForLocked(c.sandboxID, tabs)
		b.notifyBrowsersLocked(c.sandboxID)
		for _, s := range b.streams {
			if s.sandboxID == c.sandboxID && s.tab == tabID {
				toClose = append(toClose, s)
			}
		}
	}
	b.mu.Unlock()
	for _, s := range toClose {
		s.Close()
	}
	return err
}

func (c *fakeBrowserConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (b *fakeBackend) Runtime() Runtime { return b.runtime }

func (b *fakeBackend) ACPBridgeCommand(sandboxID, agent string) string {
	return "/Applications/zeolite.app/Contents/MacOS/zeolite acp-bridge " + sandboxID + " " + agent
}

func (b *fakeBackend) saveCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.saved)
}

func (b *fakeBackend) lastSaved() []sandbox.Config {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.saved) == 0 {
		return nil
	}
	return b.saved[len(b.saved)-1]
}

// fakeConn is a Terminal Session whose shell is the test.
type fakeConn struct {
	// sandbox is the sandbox the session was opened in, from the session ID
	// it forked from (if any), and id its ID there.
	sandbox, from, id string
	fromShell   *io.PipeReader
	shell       *io.PipeWriter
	mu          sync.Mutex
	typed       bytes.Buffer
	closed      bool
}

func newFakeConn() *fakeConn {
	r, w := io.Pipe()
	return &fakeConn{fromShell: r, shell: w}
}

func (c *fakeConn) ID() string { return c.id }

func (c *fakeConn) Read(p []byte) (int, error) { return c.fromShell.Read(p) }

func (c *fakeConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.typed.Write(p)
}

func (c *fakeConn) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.shell.Close()
	return nil
}

func (c *fakeConn) Resize(int, int) error { return nil }

func (c *fakeConn) state() (typed string, closed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.typed.String(), c.closed
}

// fakeStream gives a frame each time one is asked for, and counts. A
// stream whose Browser Tab stands behind another gives none.
type fakeStream struct {
	mu        sync.Mutex
	asked     int
	inputs    []string
	resizes   [][2]int
	sandboxID string
	closed    chan struct{}
	behindCh  chan struct{}
	once      sync.Once
	// tab is the Browser Tab it shows, of the backend's browser.
	tab     string
	backend *fakeBackend
}

func (s *fakeStream) Tab() string { return s.tab }

// Behind is whether the fake browser has the stream's Browser Tab
// behind another, and Front brings it forward.
func (s *fakeStream) Behind() bool {
	s.backend.mu.Lock()
	defer s.backend.mu.Unlock()
	return s.backend.behind[s.tab]
}

func (s *fakeStream) BehindChanged() <-chan struct{} { return s.behindCh }

func (s *fakeStream) Front() error {
	s.backend.mu.Lock()
	skip := s.backend.ignoreFront > 0
	if skip {
		s.backend.ignoreFront--
	}
	s.backend.mu.Unlock()
	if !skip {
		s.backend.putBehind(s.tab, false)
	}
	return s.record("front")
}

func (s *fakeStream) Resize(width, height int) error {
	s.mu.Lock()
	s.resizes = append(s.resizes, [2]int{width, height})
	s.mu.Unlock()
	return nil
}

func (s *fakeStream) resizeCalls() [][2]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([][2]int(nil), s.resizes...)
}

func (s *fakeStream) Navigate(address string) error { return s.record("navigate " + address) }
func (s *fakeStream) Edit(command viewport.EditCommand) error {
	return s.record("edit " + string(command))
}

// Selection is what the fake browser's page says is selected in it.
func (s *fakeStream) Selection(context.Context) (string, error) {
	s.record("selection")
	s.backend.mu.Lock()
	defer s.backend.mu.Unlock()
	return s.backend.selected, s.backend.selectionErr
}
func (s *fakeStream) Back(context.Context) error    { return s.record("back") }
func (s *fakeStream) Forward(context.Context) error { return s.record("forward") }

func (s *fakeStream) Next(ctx context.Context) (viewport.Frame, error) {
	s.mu.Lock()
	s.asked++
	s.mu.Unlock()
	s.backend.mu.Lock()
	pause := s.backend.framePause
	s.backend.mu.Unlock()
	if pause != nil {
		pause(s.tab)
	}
	// A Browser Tab behind another draws nothing: its stream waits.
	for s.Behind() {
		select {
		case <-s.closed:
			return viewport.Frame{}, errors.New("closed")
		case <-ctx.Done():
			return viewport.Frame{}, ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
	select {
	case <-s.closed:
		return viewport.Frame{}, errors.New("closed")
	case <-ctx.Done():
		return viewport.Frame{}, ctx.Err()
	default:
	}
	return viewport.Frame{Image: image.NewYCbCr(image.Rect(0, 0, 640, 360), image.YCbCrSubsampleRatio420), PageWidth: 1280, PageHeight: 720}, nil
}

func (s *fakeStream) record(what string) error {
	s.mu.Lock()
	s.inputs = append(s.inputs, what)
	s.mu.Unlock()
	return nil
}

func (s *fakeStream) Pointer(e viewport.PointerEvent, x, y float64, button, clicks int, _ viewport.Modifiers) error {
	// To the nearest point of the page: the view's box may be a fraction
	// of a point wide.
	return s.record(strings.Join([]string{string(e), strconv.Itoa(int(math.Round(x))), strconv.Itoa(int(math.Round(y)))}, " "))
}
func (s *fakeStream) Scroll(x, y, dx, dy float64, _ viewport.Modifiers) error {
	return s.record("scroll")
}
func (s *fakeStream) Text(text string) error { return s.record("text " + text) }
func (s *fakeStream) Compose(text string, caret int) error {
	return s.record("compose " + text + " " + strconv.Itoa(caret))
}
func (s *fakeStream) PressKey(k viewport.Key, down bool, _ viewport.Modifiers) error {
	return s.record("key " + string(k))
}
func (s *fakeStream) Close() error { s.once.Do(func() { close(s.closed) }); return nil }

func (s *fakeStream) timesAsked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked
}

// inputsSince are the inputs the stream got after its first n.
func (s *fakeStream) inputsSince(n int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.inputs[min(n, len(s.inputs)):]...)
}

func (s *fakeStream) sawInput(what string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, in := range s.inputs {
		if in == what {
			return true
		}
	}
	return false
}

type fakeViewportWindow struct {
	h        *harness
	title    string
	focused  int
	done     chan struct{}
	once     sync.Once
	onClosed func()
}

func (w *fakeViewportWindow) Update(fn func()) {
	select {
	case w.h.queue <- fn:
	case <-w.done:
	}
}

func (w *fakeViewportWindow) SetTitle(title string) { w.title = title }
func (w *fakeViewportWindow) Focus()                { w.focused++ }

func (w *fakeViewportWindow) Close() {
	closedNow := false
	w.once.Do(func() {
		closedNow = true
		close(w.done)
	})
	if !closedNow {
		return
	}
	if w.h.vpWin == w {
		w.h.vpWin = nil
		w.h.vpTT = nil
	}
	if w.onClosed != nil {
		w.onClosed()
	}
}

// harness runs a dashboard without a window.
type harness struct {
	t       *testing.T
	backend *fakeBackend
	d       *Dashboard
	tt      *ui.Tester
	vpWin   *fakeViewportWindow
	vpTT    *ui.Tester
	vpOpens int
	queue   chan func()
	// minimums are the sizes the window was told to be no smaller than,
	// in order.
	minimums [][2]int
}

func newHarness(t *testing.T, configs []sandbox.Config) *harness {
	h := &harness{t: t, backend: &fakeBackend{
		runtime: Runtime{SharedFolderRoot: "/Users/Shared/zeolite/shared.noindex"},
	}, queue: make(chan func(), 512)}
	// What goroutines send to the main thread waits here until the test,
	// which is the main thread, takes it.
	h.d = New(h.backend, configs, func(fn func()) { h.queue <- fn }, func(width, height int) {
		h.minimums = append(h.minimums, [2]int{width, height})
	})
	h.d.SetViewportOpener(func(title string, view func(), onClosed func()) ViewportWindow {
		h.vpOpens++
		fw := &fakeViewportWindow{h: h, title: title, done: make(chan struct{}), onClosed: onClosed}
		h.vpWin = fw
		// Defer mounting the second ui.Tester so opening from an event handler
		// never nests inside h.tt's turn.
		h.queue <- func() {
			select {
			case <-fw.done:
				return
			default:
			}
			if h.vpWin == fw {
				h.vpTT = ui.NewTester(view, DefaultViewportWidth, DefaultViewportHeight)
			}
		}
		return fw
	})
	// Tall enough for the whole Setup: a tester clicks only
	// what is in view.
	h.tt = ui.NewTester(h.d.View, 1200, 2000)
	t.Cleanup(h.d.Close)
	return h
}

// settle runs what was sent to the main thread and builds frames, until
// ok or a deadline.
func (h *harness) settle(what string, ok func() bool) {
	h.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for drained := false; !drained; {
			select {
			case fn := <-h.queue:
				fn()
			default:
				drained = true
			}
		}
		h.tt.Frame()
		if h.vpTT != nil {
			h.vpTT.Frame()
		}
		h.rules()
		if ok() {
			return
		}
		if time.Now().After(deadline) {
			var vpTexts []string
			if h.vpTT != nil {
				vpTexts = h.vpTT.Texts()
			}
			h.t.Fatalf("timed out waiting for %s; main=%q viewport=%q", what, h.tt.Texts(), vpTexts)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (h *harness) click(label string) {
	h.t.Helper()
	if err := h.tt.Click(label); err != nil {
		h.t.Fatalf("clicking %q: %v; the window shows %q", label, err, h.tt.Texts())
	}
	h.tt.Frame()
}

func (h *harness) clickAtWith(mods ui.Modifiers, x, y float32) {
	h.tt.HoldModifiers(mods)
	h.tt.ClickAt(ui.Point{X: x, Y: y})
	h.tt.HoldModifiers(0)
}

func (h *harness) doubleClickAt(x, y float32) {
	p := ui.Point{X: x, Y: y}
	h.tt.ClickAt(p)
	h.tt.PressButton(p, 0, 2)
	h.tt.ReleaseButton(p, 0)
}

func (h *harness) typeKey(mods ui.Modifiers, key ui.Key, text string) {
	h.tt.KeyPress(mods, key)
	h.tt.Type(text)
	h.tt.KeyRelease(mods, key)
}

// rules checks what holds of every sandbox's Panes and sessions at any
// moment: a sandbox that runs has one Pane to sixteen, four at most side
// by side and four one over another, listed in the order they stand, and
// one that does not run has none, nor a session; a session is shown in
// one Pane at most, and one that is in none is an Agent Session.
func (h *harness) rules() {
	h.t.Helper()
	if got := h.tt.Untracked(); len(got) > 0 {
		h.t.Fatalf("untracked signal reads: %v", got)
	}
	if got := h.tt.OwnedWrites(); len(got) > 0 {
		h.t.Fatalf("signal writes in owned scopes: %v", got)
	}
	if got := h.tt.StaticEffects(); len(got) > 0 {
		h.t.Fatalf("static effects/watches reading no signals: %v", got)
	}
	if h.vpTT != nil {
		if got := h.vpTT.Untracked(); len(got) > 0 {
			h.t.Fatalf("viewport untracked signal reads: %v", got)
		}
		if got := h.vpTT.OwnedWrites(); len(got) > 0 {
			h.t.Fatalf("viewport signal writes in owned scopes: %v", got)
		}
		if got := h.vpTT.StaticEffects(); len(got) > 0 {
			h.t.Fatalf("viewport static effects/watches reading no signals: %v", got)
		}
	}
	for id, v := range h.d.views {
		if !running(v.status.State) {
			if len(v.panes) != 0 || len(v.sessions) != 0 || v.root != nil {
				h.t.Fatalf("%s does not run and has %d Panes and %d sessions", id, len(v.panes), len(v.sessions))
			}
			continue
		}
		across, down := v.root.extent(nil, false)
		if len(v.panes) < 1 || across > maxPanesAcross || down > maxPanesDown || len(v.panes) > maxPanesAcross*maxPanesDown {
			h.t.Fatalf("%s runs with %d Panes, %d side by side and %d one over another, want one to %d, %d and %d at most", id, len(v.panes), across, down, maxPanesAcross*maxPanesDown, maxPanesAcross, maxPanesDown)
		}
		if !slices.Equal(v.panes, v.root.panes(nil)) {
			h.t.Fatalf("the Panes of %s are not listed in the order they stand", id)
		}
		shown := map[*session]int{}
		for _, p := range v.panes {
			if p.session == nil {
				continue
			}
			if shown[p.session]++; shown[p.session] > 1 {
				h.t.Fatalf("a session of %s is shown in two Panes", id)
			}
			if !slices.Contains(v.sessions, p.session) {
				h.t.Fatalf("a Pane of %s shows a session the sandbox does not hold", id)
			}
		}
		for _, s := range v.sessions {
			if shown[s] == 0 && s.agent == "" {
				h.t.Fatalf("a session of %s is Hidden, and is no Agent Session", id)
			}
		}
	}
}

// beside and below are what the controls that add a Pane are labelled
// on the strip of the Pane at a place, the first at 0.
func beside(pane int) string { return addPaneBesideLabel + " " + paneName(pane) }
func below(pane int) string  { return addPaneBelowLabel + " " + paneName(pane) }

// besideLast is the label of Add Pane Beside on the last Pane of the
// sandbox shown: the Pane it adds is the last in its turn.
func (h *harness) besideLast() string {
	h.t.Helper()
	v := h.d.views[h.d.selected.Peek()]
	if v == nil || len(v.panes) == 0 {
		h.t.Fatalf("the page shows no Pane to add one beside")
	}
	return beside(len(v.panes) - 1)
}

// rooms is the part of the page's width and of its height that each
// Pane of a part has, the part having this much of each.
func rooms(t *part, width, height float32, into map[*pane][2]float32) {
	if t.pane != nil {
		into[t.pane] = [2]float32{width, height}
		return
	}
	share := t.share.Peek() / 100
	if t.stacked {
		rooms(t.first, width, height*share, into)
		rooms(t.second, width, height*(1-share), into)
		return
	}
	rooms(t.first, width*share, height, into)
	rooms(t.second, width*(1-share), height, into)
}

// fill adds Panes to the sandbox shown until it has sixteen, four by
// four, each with its shell: the widest Pane that can be divided beside
// is, until none can, and then the highest that can be divided below. A
// page of one Pane is filled with sixteen of one size.
func (h *harness) fill() {
	h.t.Helper()
	v := h.d.views[h.d.selected.Peek()]
	for _, stacked := range []bool{false, true} {
		for {
			room := map[*pane][2]float32{}
			rooms(v.root, 1, 1, room)
			at, most := -1, float32(0)
			for i, p := range v.panes {
				size := room[p][0]
				if stacked {
					size = room[p][1]
				}
				if v.cannotDivide(p, stacked) == "" && size > most {
					at, most = i, size
				}
			}
			if at < 0 {
				break
			}
			label := beside(at)
			if stacked {
				label = below(at)
			}
			n := len(v.panes)
			h.click(label)
			h.settle("another Pane's shell", func() bool {
				return len(v.panes) == n+1 && !slices.ContainsFunc(v.panes, func(p *pane) bool { return p.opening })
			})
		}
	}
}

// open is the status of a sandbox whose gate is open.
var open = sandbox.Status{State: sandbox.StateGateOpen, ExitAddress: "203.0.114.7"}

// runs has sandboxes run with their gates open, as a start leaves them,
// each with the login shell of its first Pane.
func (h *harness) runs(ids ...string) {
	h.t.Helper()
	for _, id := range ids {
		if h.d.view(id) == nil {
			h.t.Fatalf("there is no sandbox %s", id)
		}
		h.d.Apply(sandbox.Update{SandboxID: id, Status: &open})
	}
	h.settle("the sandboxes' first Panes", func() bool {
		for _, id := range ids {
			if v := h.d.view(id); len(v.panes) == 0 || v.panes[0].session == nil {
				return false
			}
		}
		return true
	})
}

// ready has the workstation of a sandbox say that its Web Test Browser
// accepts connections.
func (h *harness) ready(id string) {
	h.t.Helper()
	status := h.d.view(id).workstation
	status.Browser = sandbox.BrowserState{Ready: true}
	h.d.Apply(sandbox.Update{SandboxID: id, Workstation: &status})
	h.settle("a frame", func() bool { return true })
}

// showBrowser clicks the Header's browser control and waits for the standalone
// Viewport window to mount.
func (h *harness) showBrowser() *viewportWindow {
	h.t.Helper()
	h.click(showBrowserLabel)
	h.settle("the standalone Viewport window", func() bool { return h.d.viewport != nil && h.vpTT != nil })
	return h.d.viewport
}

func (h *harness) vpClick(label string) {
	h.t.Helper()
	if h.vpTT == nil {
		h.t.Fatalf("clicking %q: Viewport window is not open", label)
	}
	if err := h.vpTT.Click(label); err != nil {
		h.t.Fatalf("clicking %q in Viewport window: %v; shows %q", label, err, h.vpTT.Texts())
	}
	h.vpTT.Frame()
}

func (h *harness) vpReplace(label, text string) {
	h.t.Helper()
	h.vpClick(label)
	h.vpTT.Key(ui.Cmd, ui.KeyA)
	if text == "" {
		h.vpTT.Key(0, ui.KeyBackspace)
	} else {
		h.vpTT.Type(text)
	}
	h.vpTT.Frame()
}

func (h *harness) vpTypeKey(mods ui.Modifiers, key ui.Key, text string) {
	h.vpTT.KeyPress(mods, key)
	h.vpTT.Type(text)
	h.vpTT.KeyRelease(mods, key)
}

func (h *harness) vpClose() {
	h.t.Helper()
	if h.vpWin != nil {
		h.vpWin.Close()
	}
}

// Labels of the standalone Viewport window's controls.
const (
	viewportLabel = "Viewport"
	addressLabel  = "Address"
	tabsLabel     = "Browser Tabs"
)

// connOf is the connection of the session a Pane of a sandbox shows.
func (h *harness) connOf(id string, pane int) *fakeConn {
	h.t.Helper()
	v := h.d.view(id)
	if pane >= len(v.panes) || v.panes[pane].session == nil {
		h.t.Fatalf("Pane %d of %s shows no session", pane+1, id)
	}
	for _, c := range h.backend.opened() {
		if c.id == v.panes[pane].session.id {
			return c
		}
	}
	h.t.Fatalf("the session of Pane %d of %s was not opened by the backend", pane+1, id)
	return nil
}

// rest rests the pointer on what shows label, or is labelled so, until
// its tooltip shows. The pointer comes to it from elsewhere: a press on
// an element hides its tooltip until the pointer has left it.
func (h *harness) rest(label string) {
	h.t.Helper()
	h.tt.MoveTo(ui.Point{X: 1, Y: 1})
	h.tt.Frame()
	at, ok := h.tt.Find(label)
	if !ok {
		h.t.Fatalf("nothing shows %q to rest the pointer on; the window shows %q", label, h.tt.Texts())
	}
	h.tt.MoveTo(ui.Point{X: at.X+at.W/2, Y: at.Y+at.H/2})
	h.tt.Frame()
	h.tt.Advance(700 * time.Millisecond)
	h.tt.Frame()
	h.tt.Frame()
}

// park takes the pointer off everything that has something to say:
// what it rested on says nothing more.
func (h *harness) park() {
	h.tt.MoveTo(ui.Point{X: 1, Y: 1})
	h.tt.Frame()
}

// told is what the window shows while the pointer rests on what shows
// label: its tooltip among the rest. The pointer leaves again.
func (h *harness) told(label string) string {
	h.t.Helper()
	h.rest(label)
	texts := strings.Join(h.tt.Texts(), "|")
	h.park()
	return texts
}

// facts are what the Card of the sandbox of this name says of it to
// whoever rests the pointer on it: each fact's label, a bar, and its
// value, from its state on.
func (h *harness) facts(name string) string {
	h.t.Helper()
	texts := h.told(name)
	from := strings.LastIndex(texts, "|State|")
	if from < 0 {
		h.t.Fatalf("the Card of %s says no facts; the window shows %s", name, texts)
	}
	return texts[from+1:]
}

// replace replaces the text of the field with this label.
func (h *harness) replace(label, text string) {
	h.t.Helper()
	h.click(label)
	h.tt.Key(ui.Cmd, ui.KeyA)
	h.tt.Type(text)
	h.tt.Frame()
}

// find chooses, in the combobox with this label, the first of its
// choices that what is typed finds.
func (h *harness) find(label, typed string) {
	h.t.Helper()
	h.replace(label, typed)
	h.tt.Key(0, ui.KeyEnter)
	h.tt.Frame()
	h.tt.Frame()
}

// The Interfaces the fake Mac has, as the form names them, in the order
// it offers them.
const (
	ifaceWiFi   = "Wi-Fi · en0"
	ifaceTunnel = "utun4"
	ifaceUSB    = "USB 10/100/1000 LAN · en7"
)

var ifaceChoices = []string{ifaceWiFi, ifaceTunnel, ifaceUSB}

// count is how many of the window's texts are exactly this one.
func (h *harness) count(text string) int {
	n := 0
	for _, other := range h.tt.Texts() {
		if other == text {
			n++
		}
	}
	return n
}

// choose makes a choice in the control labelled label: it opens with a
// click and the choice is made with the keys, from the first of the
// options down to the one wanted.
func (h *harness) choose(label string, options []string, want string) {
	h.t.Helper()
	h.click(label)
	h.settle("the choices of "+label, func() bool {
		for _, option := range options {
			if h.count(option) == 0 {
				return false
			}
		}
		return true
	})
	h.tt.Key(0, ui.KeyHome)
	for _, option := range options {
		if option == want {
			break
		}
		h.tt.Key(0, ui.KeyDown)
	}
	h.tt.Key(0, ui.KeyEnter)
	h.tt.Frame()
	h.tt.Frame()
}

// gated is a valid config.
func gated(id, name string) sandbox.Config {
	cfg := sandbox.NewConfig(id, name)
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{{Name: "en0", ExpectedExitAddresses: []string{"203.0.114.7"}}}
	cfg.Gate.ProbeURLs = []string{"https://probe.example.com/ip"}
	return cfg
}

// browserWaits is what the Viewport window says until the Web Test Browser
// is ready.
const browserWaits = "Waiting for Web Test Browser to be ready…"

func TestEmptyDashboardOffersANewSandbox(t *testing.T) {
	h := newHarness(t, nil)
	if !h.tt.HasText("No sandboxes yet") {
		t.Fatalf("an empty dashboard shows %q", h.tt.Texts())
	}
	h.click("New Sandbox")
	h.settle("the new sandbox's Setup", func() bool { return h.tt.HasText("Interfaces") })
	if len(h.d.configs) != 1 || h.d.configs[0].Name != "Sandbox 1" || h.d.configs[0].Gate.Resolver != sandbox.DefaultResolver {
		t.Errorf("configs %+v", h.d.configs)
	}
	h.settle("the new sandbox to be saved", func() bool { return len(h.backend.lastSaved()) == 1 })
}

func TestRuntimeProblemIsShown(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.backend.runtime.Problem = "The Docker daemon mounts /Users: sandboxes could reach your files."
	h.d.NotifyRuntimeChange()
	h.tt.Frame()
	if !h.tt.HasText("The Docker daemon mounts /Users: sandboxes could reach your files.") {
		t.Errorf("the VM's problem is not shown: %q", h.tt.Texts())
	}
}

func TestConfigProblemIsShown(t *testing.T) {
	const problem = "The saved sandboxes could not be read: invalid character '}' looking for beginning of value"
	for _, configs := range [][]sandbox.Config{nil, {gated("s1", "Research")}} {
		h := newHarness(t, configs)
		h.backend.runtime.ConfigProblem = problem
		h.d.NotifyRuntimeChange()
		h.tt.Frame()
		if !h.tt.HasText(problem) {
			t.Errorf("ConfigProblem not rendered in banner (configs=%d): %q", len(configs), h.tt.Texts())
		}
	}
}

// When deleting a Shared Folder succeeds but the follow-up listing fails,
// the deleted folder disappears from the sidebar anyway, and save/folder
// error banners clear independently on their next success.
func TestDeletedSharedFolderDisappearsWhenFollowUpListingFailsAndBannersClear(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.tt.Resize(1280, 900)
	h.onDisk("ephemeral")

	// Trigger a save failure first so both banners are tested independently.
	h.backend.mu.Lock()
	h.backend.saveErr = errors.New("disk full")
	h.backend.mu.Unlock()
	h.d.save()
	h.settle("save error banner", func() bool {
		return h.tt.HasText("Saving the sandboxes failed: disk full")
	})

	// Delete "ephemeral" with RemoveSharedFolder succeeding and SharedFolders failing.
	h.click("ephemeral")
	h.backend.mu.Lock()
	h.backend.foldersErr = errors.New("permission denied")
	h.backend.mu.Unlock()
	h.click("Delete")
	h.settle("delete dialog", func() bool { return h.tt.HasText("Delete the Shared Folder “ephemeral”?") })
	h.click("Delete")
	h.settle("deleted folder removed and listing error shown", func() bool {
		return !slices.Contains(h.d.folders, "ephemeral") &&
			!slices.Contains(h.tt.Texts(), "ephemeral") &&
			h.tt.HasText("The Shared Folders could not be listed: permission denied") &&
			h.tt.HasText("Saving the sandboxes failed: disk full")
	})

	// Next successful Save clears only saveProblem, leaving foldersProblem visible.
	h.backend.mu.Lock()
	h.backend.saveErr = nil
	h.backend.mu.Unlock()
	h.d.save()
	h.settle("save banner cleared", func() bool {
		return !h.tt.HasText("Saving the sandboxes failed: disk full") &&
			h.tt.HasText("The Shared Folders could not be listed: permission denied")
	})

	// Next successful SharedFolders clears foldersProblem.
	h.backend.mu.Lock()
	h.backend.foldersErr = nil
	h.backend.mu.Unlock()
	h.d.listSharedFolders()
	h.settle("folders banner cleared", func() bool {
		return !h.tt.HasText("The Shared Folders could not be listed: permission denied")
	})
}

func TestSetupShowsErrorsOnTheirFieldsAndRefusesToSave(t *testing.T) {
	// A timezone that was saved and is none: the form shows it as it is.
	cfg := gated("s1", "Research")
	cfg.Clock.Timezone = "Mars/Olympus"
	h := newHarness(t, []sandbox.Config{cfg})
	saves := h.backend.saveCount()

	h.replace("Resolver", "192.168.5.3")
	h.click("Save")
	for _, want := range []string{
		"Enter the Resolver as a public IPv4 address such as 1.1.1.1",
		`"Mars/Olympus" is not an IANA timezone name`,
		"Not saved: see the fields marked above.",
	} {
		if !h.tt.HasText(want) {
			t.Errorf("the form does not show %q; it shows %q", want, h.tt.Texts())
		}
	}
	if h.backend.saveCount() != saves || h.d.configs[0].Gate.Resolver != sandbox.DefaultResolver {
		t.Error("a config with errors was saved")
	}

	h.replace("Resolver", "9.9.9.9")
	h.find("Timezone", "berlin")
	h.replace("Name", "研究")
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 && h.tt.HasText("Saved.") })
	got := h.backend.lastSaved()[0]
	if got.Gate.Resolver != "9.9.9.9" || got.Clock.Timezone != "Europe/Berlin" || got.Name != "研究" || got.ID != "s1" {
		t.Errorf("saved %+v", got)
	}
	if !h.tt.HasText("Saved.") || h.tt.HasText("Not saved: see the fields marked above.") {
		t.Errorf("after a good save the form shows %q", h.tt.Texts())
	}
}

// Setup shows "Saved." only after asynchronous persistence succeeds,
// never while a write is still in flight or after persistence fails.
func TestSetupShowsSavedOnlyAfterPersistenceSucceeds(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	started := make(chan struct{})
	release := make(chan struct{})
	h.backend.mu.Lock()
	h.backend.saveErr = errors.New("disk full")
	h.backend.savePause = func() {
		close(started)
		<-release
	}
	h.backend.mu.Unlock()

	h.replace("Name", "Updated")
	h.click("Save")
	<-started
	h.tt.Frame()
	if h.tt.HasText("Saved.") {
		t.Fatalf("Setup showed Saved. while Backend.Save was still in flight: %q", h.tt.Texts())
	}

	close(release)
	h.settle("save error banner", func() bool {
		return h.tt.HasText("Saving the sandboxes failed: disk full")
	})
	if h.tt.HasText("Saved.") {
		t.Fatalf("Setup showed Saved. after Backend.Save failed: %q", h.tt.Texts())
	}

	// Once persistence succeeds, the error banner clears and Saved. appears.
	h.backend.mu.Lock()
	h.backend.saveErr = nil
	h.backend.savePause = nil
	h.backend.mu.Unlock()
	h.click("Save")
	h.settle("persisted save confirmation", func() bool {
		return h.tt.HasText("Saved.") && !h.tt.HasText("Saving the sandboxes failed: disk full")
	})
}

// The exit addresses expected at a way out are typed, or taken from what
// the sandbox's own gate saw there: the field offers those, expected or
// not, and nothing the gate did not see, nor what a config cannot
// expect, nor what another way out was seen at.
func TestTheGatesAddressesAreOfferedAmongThoseExpected(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.AllowedInterfaces = append(cfg.AllowedInterfaces, sandbox.AllowedInterface{Name: "utun4", AnyExitAddress: true})
	h := newHarness(t, []sandbox.Config{cfg})
	v := h.d.view("s1")
	const exits = "Expected exit addresses for Interface 1"
	offered := func() string {
		texts := h.tt.Texts()
		from := slices.Index(texts, seenByGate)
		if from < 0 {
			return ""
		}
		var addresses []string
		for _, text := range texts[from+1:] {
			if _, err := sandbox.ParsePublicIPv4(text); err != nil {
				break
			}
			addresses = append(addresses, text)
		}
		return strings.Join(addresses, " ")
	}
	open := func() {
		t.Helper()
		h.click("Name")
		h.click(exits)
		h.tt.Frame()
	}

	// Nothing was seen: the field is one to type in, and offers nothing.
	open()
	if h.tt.HasText(seenByGate) {
		t.Fatalf("before the gate saw anything the field offers %q", h.tt.Texts())
	}

	// The gate says what it sees: an address that is expected, one that
	// is not, for which it is locked, and what no config may expect.
	saw := func(iface, address string) {
		h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{Interface: iface, ExitAddress: address}})
	}
	saw("en0", "203.0.114.7")
	saw("en0", "198.51.101.9")
	saw("en0", "2001:db8::1")
	saw("en0", "10.0.0.1")
	saw("en0", "")
	saw("", "198.51.101.200")
	saw("utun4", "198.51.101.44")
	saw("en0", "198.51.101.9")
	open()
	if got := offered(); got != "198.51.101.9" {
		t.Fatalf("with 203.0.114.7 listed, the field offers %q: %q", got, h.tt.Texts())
	}
	// One that is taken stands after the ones listed, and is offered no
	// longer.
	h.tt.Key(0, ui.KeyDown)
	h.tt.Key(0, ui.KeyEnter)
	h.tt.Frame()
	if got := v.draft.interfaces.Peek()[0].exits.Peek(); got != "203.0.114.7, 198.51.101.9" {
		t.Fatalf("after the address seen was taken the row expects %q", got)
	}
	open()
	if h.tt.HasText(seenByGate) {
		t.Errorf("with every address seen listed the field offers %q", h.tt.Texts())
	}

	// While an address is typed, those that begin as it does are
	// offered, the latest first, and Enter takes the first in the place
	// of what was typed.
	saw("en0", "198.51.101.77")
	h.replace(exits, "203.0.114.7, 198")
	if got := offered(); got != "198.51.101.77 198.51.101.9" {
		t.Fatalf("with 198 typed the field offers %q: %q", got, h.tt.Texts())
	}
	h.tt.Key(0, ui.KeyEnter)
	h.tt.Frame()
	if got := v.draft.interfaces.Peek()[0].exits.Peek(); got != "203.0.114.7, 198.51.101.77" {
		t.Fatalf("after Enter the row expects %q", got)
	}
	// What is typed next stands after it.
	h.tt.Type(" 192.0.3.5")
	h.tt.Frame()
	if got := v.draft.interfaces.Peek()[0].exits.Peek(); got != "203.0.114.7, 198.51.101.77 192.0.3.5" {
		t.Errorf("typed after an address was taken, the row expects %q", got)
	}

	// What was seen is still offered once the sandbox stopped, and one is
	// taken with the pointer as with the keys. What was typed by hand is
	// the sandbox's as what was taken is.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	open()
	if got := offered(); got != "198.51.101.9" {
		t.Errorf("after a stop the field offers %q: %q", got, h.tt.Texts())
	}
	h.click("198.51.101.9")
	h.tt.Frame()
	if got := v.draft.interfaces.Peek()[0].exits.Peek(); got != "203.0.114.7, 198.51.101.77, 192.0.3.5, 198.51.101.9" || h.tt.HasText(seenByGate) {
		t.Fatalf("after a click on the address offered the row expects %q: %q", got, h.tt.Texts())
	}
	saves := h.backend.saveCount()
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 })
	if got := h.backend.lastSaved()[0].AllowedInterfaces[0].ExpectedExitAddresses; !slices.Equal(got, []string{"203.0.114.7", "198.51.101.77", "192.0.3.5", "198.51.101.9"}) {
		t.Errorf("saved the expected exit addresses %q", got)
	}

	// No more than the latest few are kept of a way out whose exit
	// address keeps changing.
	for i := range 20 {
		saw("utun4", "198.51.101."+strconv.Itoa(100+i))
	}
	if got := v.seenExits["utun4"]; len(got) != maxSeenExits || got[0] != "198.51.101.119" {
		t.Errorf("of 21 addresses seen at one way out, %q are kept", got)
	}
}

func TestSetupResourceSteps(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	var shown []string
	for _, field := range []string{"CPUs", "Memory (GB)", "/dev/shm (GB)"} {
		h.click(field)
		control, ok := h.tt.AccessByRole(ui.RoleTextField, field)
		if !ok {
			t.Fatalf("missing resource field %q", field)
		}
		shown = append(shown, control.Value)
		h.tt.Key(0, ui.KeyUp)
		h.tt.Frame()
	}
	if !slices.Equal(shown, []string{"2", "4", "2"}) {
		t.Fatalf("initial CPU, memory and shared memory values = %v", shown)
	}
	h.click("Save")
	h.settle("resource changes to be saved", func() bool { return len(h.backend.lastSaved()) > 0 })
	if got, want := h.backend.lastSaved()[0].Resources, (sandbox.Resources{CPUs: 3, MemoryMB: 5120, ShmMB: 3072}); got != want {
		t.Errorf("saved resources = %+v, want %+v", got, want)
	}
}

func TestSavingSetupPreservesFractionalResources(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.Resources = sandbox.Resources{CPUs: 1.5, MemoryMB: 4608, ShmMB: 2304}
	h := newHarness(t, []sandbox.Config{cfg})
	h.click("Save")
	h.settle("resources to be saved", func() bool { return len(h.backend.lastSaved()) > 0 })
	if got := h.backend.lastSaved()[0].Resources; got != cfg.Resources {
		t.Errorf("saved resources = %+v, want %+v", got, cfg.Resources)
	}
}

// Every field of a sandbox's resources that has something to know says
// it behind its glyph: /dev/shm what it is for, and that it is memory.
func TestSharedMemorySaysWhatItIs(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	told := h.told("About /dev/shm (GB)")
	for _, want := range []string{"can crash with less than 2 GB", "counts against the sandbox's memory"} {
		if !strings.Contains(told, want) {
			t.Errorf("/dev/shm does not say %q: %s", want, told)
		}
	}
}

// A sandbox's clock is this Mac's, and its Setup asks for nothing but
// the timezone it reads in: one of those offered, found by typing, or
// that of the exit address, which asks for its probe.
func TestTheTimezoneIsChosenAmongThoseOffered(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	v := h.d.view("s1")
	for _, gone := range []string{"Real clock", "Start at (UTC)", "Timezone probe"} {
		if h.tt.HasText(gone) {
			t.Errorf("the Setup of a new sandbox shows %q", gone)
		}
	}
	// Opened, it shows them all, that of the exit address first.
	h.click("Timezone")
	h.tt.Key(0, ui.KeyDown)
	h.settle("the timezones", func() bool { return h.count(timezoneOfExit) == 1 && h.count("Africa/Abidjan") == 1 })
	h.tt.Key(0, ui.KeyEscape)
	h.tt.Frame()

	h.find("Timezone", "tokyo")
	if v.draft.timezone.Peek() != "Asia/Tokyo" {
		t.Fatalf("typing tokyo and taking the first chose %q", v.draft.timezone.Peek())
	}
	// What was typed and is no timezone is not kept.
	h.replace("Timezone", "Mars/Olympus")
	h.click("Name")
	h.tt.Frame()
	if v.draft.timezone.Peek() != "Asia/Tokyo" {
		t.Errorf("typing a name that is no timezone's left %q", v.draft.timezone.Peek())
	}

	h.find("Timezone", "exit address")
	h.settle("the timezone probe's field", func() bool { return h.tt.HasText("Timezone probe") })
	h.click("Save")
	if !h.tt.HasText("enter an https:// URL") {
		t.Errorf("with no timezone probe the form shows %q", h.tt.Texts())
	}
	h.replace("Timezone probe URL", "https://probe.example.com/timezone")
	h.click("Save")
	h.settle("the config to be saved", func() bool {
		s := h.backend.lastSaved()
		return len(s) == 1 && s[0].Clock == sandbox.ClockPolicy{Timezone: sandbox.TimezoneAuto, TimezoneProbeURL: "https://probe.example.com/timezone"}
	})
	// Shown again, it is still that of the exit address.
	if again := newDraft(h.backend.lastSaved()[0]); again.timezone.Peek() != timezoneOfExit {
		t.Errorf("a sandbox saved with the exit address's timezone shows %q", again.timezone.Peek())
	}
}

func TestNameTakesComposedText(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "")})
	h.click("Name")
	h.tt.Compose("yan'jiu", 7)
	h.tt.Frame()
	if got := h.d.view("s1").draft.name.Peek(); got != "" {
		t.Errorf("the name is %q while composing", got)
	}
	h.tt.Type("研究")
	h.tt.Frame()
	if got := h.d.view("s1").draft.name.Peek(); got != "研究" {
		t.Errorf("the name is %q after the composition was committed", got)
	}
	h.tt.Compose("shi", 3)
	h.tt.Compose("", 0)
	h.tt.Type("室")
	h.tt.Frame()
	if got := h.d.view("s1").draft.name.Peek(); got != "研究室" {
		t.Errorf("the name is %q after a canceled and a committed composition", got)
	}
}

func TestCardsFollowTheSandboxes(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Scraper")})
	if n := strings.Count(strings.Join(h.tt.Texts(), "|"), "STOPPED"); n < 2 {
		t.Fatalf("two stopped sandboxes show %q", h.tt.Texts())
	}
	h.d.Apply(sandbox.Update{SandboxID: "s2", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockExitAddressMismatch, ExitAddress: "198.51.101.9"}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateOpen, ExitAddress: "203.0.114.7"}})
	h.tt.Frame()
	for _, want := range []string{"GATE OPEN", "GATE LOCKED", "GATE OPEN [203.0.114.7]"} {
		if !h.tt.HasText(want) {
			t.Errorf("the window lacks %q: %q", want, h.tt.Texts())
		}
	}
	// The other sandbox's page says why its gate is locked.
	h.click("Scraper")
	if !h.tt.HasText("GATE LOCKED [Exit Address Mismatch]") {
		t.Errorf("the locked sandbox's page shows %q", h.tt.Texts())
	}
	// News of a sandbox that no longer exists is ignored.
	h.d.Apply(sandbox.Update{SandboxID: "gone", Status: &sandbox.Status{State: sandbox.StateGateOpen}})
}

func TestStartStopCloneDestroy(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	// A sandbox that does not run shows its Setup, and its Header has
	// no control that would show it.
	if !h.tt.HasText(sectionNetwork) || h.tt.HasText("Pane 1") || h.tt.HasText("Setup") || h.tt.HasText("Stop") {
		t.Fatalf("a stopped sandbox shows %q", h.tt.Texts())
	}
	h.click("Start")
	if !h.tt.HasText("STARTING") || !h.tt.HasText("Starting…") || h.tt.HasText(sectionNetwork) || h.count("Start") != 0 {
		t.Errorf("after Start the window shows %q", h.tt.Texts())
	}
	h.settle("the backend to be asked to start", func() bool {
		h.backend.mu.Lock()
		defer h.backend.mu.Unlock()
		return len(h.backend.started) == 1 && h.backend.started[0].ID == "s1"
	})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &open})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{Open: true, ExitAddress: "203.0.114.7", ProbeLatency: 42 * time.Millisecond, PacketsPassed: 1234, PacketsRejected: 5}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{Clock: "2026-11-10T09:00:00+09:00"}})
	// Running, it shows one Pane with a login shell, opened once: more
	// news of its gate opens no other.
	v := h.d.view("s1")
	h.settle("the first Pane's shell", func() bool { return h.tt.HasText("Pane 1") && len(v.panes) == 1 && v.panes[0].session != nil })
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &open})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockProbeUnanswered}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &open})
	h.settle("a frame", func() bool { return true })
	if conns := h.backend.opened(); len(conns) != 1 || conns[0].sandbox != "s1" || v.panes[0].session.id != conns[0].id {
		t.Errorf("the start opened %d sessions, want one login shell in the sandbox", len(conns))
	}
	// What its gate and its workstation do, its Card says.
	facts := h.facts("Research")
	for _, want := range []string{"State|GATE OPEN [203.0.114.7]", "Exit address|203.0.114.7", "Probe latency|42 ms", "Packets|1234 passed, 5 rejected", "Sandbox clock|2026-11-10T09:00:00+09:00"} {
		if !strings.Contains(facts, want) {
			t.Errorf("the Card's facts lack %q: %s", want, facts)
		}
	}
	if strings.Contains(h.told("Research"), "|Agents|") {
		t.Errorf("a Card names an agent, and none runs in its sandbox: %s", h.told("Research"))
	}

	h.click("Stop")
	h.settle("the sandbox to stop", func() bool { return h.tt.HasText(sectionNetwork) && !h.tt.HasText("Pane 1") })
	if len(h.backend.stopped) != 1 {
		t.Errorf("stopped %v", h.backend.stopped)
	}
	if _, closed := h.backend.opened()[0].state(); !closed {
		t.Error("the stop left the Pane's session open")
	}

	// A start that fails says why, and the sandbox's page is its Setup.
	h.backend.startErr = errors.New("the gate is not in place")
	h.click("Start")
	h.settle("the failure", func() bool { return h.tt.HasText("the gate is not in place") && h.tt.HasText(sectionNetwork) })
	h.backend.startErr = nil

	// A clone has a Home of its own.
	h.click("Clone")
	if len(h.d.configs) != 2 || h.d.configs[1].Name != "Research copy" || h.d.configs[1].ID == "s1" {
		t.Fatalf("after Clone the configs are %+v", h.d.configs)
	}
	h.settle("the clone to be shown", func() bool { return h.tt.HasText("Research copy") })

	h.click("Destroy")
	h.settle("the question", func() bool { return h.tt.HasText("Destroy “Research copy”?") })
	h.click("Cancel")
	if len(h.d.configs) != 2 {
		t.Fatal("Cancel destroyed the sandbox")
	}
	h.click("Destroy")
	h.settle("the question", func() bool { return h.tt.HasText("Destroy “Research copy”?") })
	h.tt.Key(0, ui.KeyEnter)
	h.settle("Enter to dismiss the alert", func() bool { return h.d.destroyingID == "" })
	if len(h.d.configs) != 2 || h.d.view(h.d.selected.Peek()).busy {
		t.Fatal("Enter began destroying the sandbox")
	}
	h.click("Destroy")
	h.click("Destroy")
	h.settle("the sandbox to be destroyed", func() bool { return len(h.d.configs) == 1 })
	if h.d.configs[0].ID != "s1" {
		t.Errorf("the wrong sandbox was destroyed: %+v", h.d.configs)
	}
}

// Start saves the Setup first, and starts nothing whose Setup has
// something wrong in it: the form says what, on its field.
func TestStartRefusesAnInvalidConfig(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.Gate.ProbeURLs = nil
	h := newHarness(t, []sandbox.Config{cfg})
	h.click("Start")
	if len(h.backend.started) != 0 || h.backend.saveCount() != 0 {
		t.Fatal("an invalid config was saved or started")
	}
	if !h.tt.HasText("Enter a probe URL") || !h.tt.HasText("Not saved: see the fields marked above.") {
		t.Errorf("the window does not say what is wrong: %q", h.tt.Texts())
	}
	// Check starts nothing either.
	h.click("Check")
	if len(h.backend.started) != 0 {
		t.Fatal("Check started a sandbox whose Setup has something wrong in it")
	}
}

// No sandbox is paired with an agent, and a start starts none: a sandbox
// is started as it is, its page offers no agent to choose, and its
// config names none. An agent is what its user types in a Pane, or what
// an ACP client names to the sandbox's ACP Bridge: the Setup names the
// agents only as the controls that copy that command, each an agent's
// glyph with no word beside it.
func TestASandboxIsPairedWithNoAgent(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	// named are the texts and labels of the window that name an agent.
	named := func() []string {
		var texts []string
		for _, text := range h.tt.Texts() {
			for _, a := range sandbox.KnownAgents {
				if strings.Contains(text, a.Title) {
					texts = append(texts, text)
					break
				}
			}
		}
		return texts
	}
	names := func(when string) {
		t.Helper()
		if got := named(); len(got) != 0 {
			t.Errorf("%s the Setup names an agent: %q", when, got)
		}
		if h.count("Agent") != 0 {
			t.Errorf("%s the Setup speaks of an agent: %q", when, h.tt.Texts())
		}
	}
	names("at first")
	// With an ACP Bridge the agents are there as glyphs: each is named
	// by what its control is called, for whoever does not see it or
	// rests on it, and by nothing else.
	h.giveFolder("research")
	h.click(acpBridgeLabel)
	var want []string
	for _, a := range sandbox.KnownAgents {
		if len(a.ACP) > 0 {
			want = append(want, copyCommandFor+a.Title)
		}
	}
	if got := named(); !slices.Equal(got, want) || h.count("Agent") != 0 {
		t.Errorf("with an ACP Bridge the Setup names agents as %q, want only the controls %q", got, want)
	}
	h.click(acpBridgeLabel)
	h.giveFolder(sharedFolderNone)
	names("without one again")
	if told := h.told("Start"); !strings.Contains(told, "|Start|") && !strings.HasSuffix(told, "|Start") {
		t.Errorf("Start says %s", told)
	}
	h.park()
	h.click("Start")
	h.settle("the start", func() bool { return len(h.backend.started) == 1 })
	h.runs("s1")
	// The one thing the app opened there is a login shell.
	if conns := h.backend.opened(); len(conns) != 1 {
		t.Errorf("a start opened %d sessions", len(conns))
	}
	// What is saved of a sandbox names no agent.
	fields := reflect.TypeFor[sandbox.Config]()
	for i := range fields.NumField() {
		if name := fields.Field(i).Name; strings.Contains(name, "Agent") {
			t.Errorf("a sandbox's config has the field %s", name)
		}
	}
}

// A running sandbox's Terminal Sessions are login shells in its Panes:
// what is typed reaches the shell of the Pane that has the keyboard, a
// session keeps its screen while another sandbox is shown, and a
// sandbox that stops takes its sessions with it.
func TestSandboxTerminalSessions(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Scraper")})
	h.d.Apply(sandbox.Update{SandboxID: "s2", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockProbeUnanswered}})
	h.runs("s1")
	h.settle("the locked sandbox's first Pane", func() bool { v := h.d.view("s2"); return len(v.panes) == 1 && v.panes[0].session != nil })

	// The first Pane's shell has the keyboard as soon as it is there.
	first := h.connOf("s1", 0)
	first.shell.Write([]byte("research$ "))
	term := h.d.view("s1").panes[0].session.term
	h.settle("the shell's prompt", func() bool { return strings.Contains(term.Text(), "research$") })
	h.tt.Type("ls")
	h.settle("what was typed to reach the shell", func() bool { typed, _ := first.state(); return typed == "ls" })
	if got := h.d.view("s1").panes[0].session.id; got != first.id || got == "" {
		t.Errorf("the session is known by the ID %q, and its connection by %q", got, first.id)
	}

	// A session of another sandbox is another shell, and this one keeps
	// its screen meanwhile.
	h.click("Scraper")
	second := h.connOf("s2", 0)
	if second == first || second.sandbox != "s2" {
		t.Fatalf("the other sandbox's Pane shows the session %q of %q", second.id, second.sandbox)
	}
	if _, ok := h.tt.Find("Pane 1 of Scraper"); !ok {
		t.Errorf("the Pane does not say which sandbox it is of: %q", h.tt.Texts())
	}
	h.click("Terminal")
	h.tt.Type("pwd")
	h.settle("typing to reach the second shell only", func() bool {
		typed, _ := second.state()
		return typed == "pwd"
	})
	if typed, _ := first.state(); typed != "ls" {
		t.Errorf("the first shell got %q", typed)
	}
	h.click("Research")
	h.settle("the first session's screen again", func() bool { return strings.Contains(term.Text(), "research$") })

	// A sandbox that stops takes its sessions with it: the connection
	// closes, which hangs the shell up.
	h.d.Apply(sandbox.Update{SandboxID: "s2", Status: &sandbox.Status{State: sandbox.StateStopped}})
	h.settle("the stopped sandbox's session to close", func() bool {
		_, closed := second.state()
		return closed && len(h.d.view("s2").sessions) == 0
	})
	if _, closed := first.state(); closed {
		t.Error("one sandbox's stop closed another's session")
	}
}

// The MCP calls have a control in the Header once there is one to list:
// it shows them in the Panes' place, and the Panes again.
func TestMCPCallsAreListed(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.runs("s1")
	// With no call yet there is no control for them: the Pane is what is
	// shown.
	if h.tt.HasText(mcpCallsLabel) || !h.tt.HasText("Terminal") {
		t.Errorf("before any MCP call the window shows %q", h.tt.Texts())
	}
	h.d.Apply(sandbox.Update{SandboxID: "s1", MCPCall: &sandbox.MCPCall{Time: time.Now(), Server: "browser", FromAgent: true, Method: "tools/call", Summary: `{"name":"navigate"}`}})
	h.tt.Frame()
	// The control comes with the first call, in the Header, and what is
	// shown stays: the Pane, until the control is clicked.
	at, ok := h.tt.Find(mcpCallsLabel)
	if !ok || at.Y+at.H > HeaderHeight || !h.tt.HasText("Terminal") || h.tt.HasText(`tools/call {"name":"navigate"}`) {
		t.Fatalf("after the first MCP call the control is at %+v and the window shows %q", at, h.tt.Texts())
	}
	h.click(mcpCallsLabel)
	if !h.tt.HasText(`tools/call {"name":"navigate"}`) || !h.tt.HasText("browser") || h.tt.HasText("Terminal") || h.tt.HasText(addPaneBesideLabel) {
		t.Errorf("the list shows %q", h.tt.Texts())
	}
	// The session behind the list goes on, and is not looked at: what it
	// asks for marks its sandbox.
	h.connOf("s1", 0).shell.Write([]byte("\a"))
	h.settle("the ring to be told", func() bool { return h.needs("s1") == "Session needs attention" })
	h.click(mcpCallsLabel)
	h.settle("the Pane again", func() bool { return h.tt.HasText("Terminal") && h.needs("s1") == "" })
	// A sandbox that stops has no list to show at its next start.
	h.click(mcpCallsLabel)
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	h.runs("s1")
	if !h.tt.HasText("Terminal") {
		t.Errorf("started again, the sandbox shows %q", h.tt.Texts())
	}
}

func TestViewportIsPacedByTheView(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.backend.browse(viewport.BrowserTab{ID: "t1", Title: "Example Domain", Address: "https://example.com/"})
	h.d.view("s1").running = cfg
	h.runs("s1")
	// A running sandbox shows its Panes and opens no browser connection until
	// the user opens the standalone Viewport window.
	h.ready("s1")
	for range 5 {
		h.settle("a frame", func() bool { return true })
	}
	if h.d.viewport != nil || len(h.backend.opens()) != 0 || len(h.backend.openedBrowsers()) != 0 {
		t.Fatalf("before opening Viewport, opened %d streams and %d browsers", len(h.backend.opens()), len(h.backend.openedBrowsers()))
	}

	vw := h.showBrowser()
	h.settle("the first frame", func() bool { return vw.bitmap.Peek() != nil && vw.stream != nil })
	stream := h.backend.opens()[0]
	revBefore := h.d.rev.Peek()
	askedBefore := stream.timesAsked()
	h.settle("more frames while the Viewport window paints", func() bool { return stream.timesAsked() >= askedBefore+5 })
	if got := h.d.rev.Peek(); got != revBefore {
		t.Errorf("steady-state Viewport frames bumped main dashboard rev from %d to %d", revBefore, got)
	}

	// Input goes to the stream, at the page's coordinates: the frame is
	// 640 wide for a page of 1280.
	box, ok := h.vpTT.Find(viewportLabel)
	if !ok {
		t.Fatalf("no viewport in the Viewport window: %q", h.vpTT.Texts())
	}
	h.vpTT.ClickAt(ui.Point{X: box.X + box.W/2, Y: box.Y + box.H/2})
	h.settle("the click to reach the stream", func() bool {
		return stream.sawInput("mousePressed 640 360") && stream.sawInput("mouseReleased 640 360")
	})
	h.vpTT.Type("你好")
	h.settle("the text to reach the stream", func() bool { return stream.sawInput("text 你好") })
	h.vpTT.Key(0, ui.KeyEnter)
	h.settle("the key to reach the stream", func() bool { return stream.sawInput("key Enter") })

	// Opening Setup in the main window does not disturb the standalone Viewport window,
	// whereas when the Viewport window stops painting nothing more is asked of the stream.
	asked := stream.timesAsked()
	time.Sleep(50 * time.Millisecond)
	if after := stream.timesAsked(); after > asked+1 {
		t.Errorf("an unpainted Viewport asked for %d more frames", after-asked)
	}
	h.settle("frames again when painted", func() bool { return stream.timesAsked() >= asked+3 })

	// A sandbox that stops closes the standalone Viewport window, its browser
	// connection, and its stream.
	bc := h.backend.openedBrowsers()[0]
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	if h.d.viewport != nil {
		t.Error("Viewport window stayed open after its running sandbox stopped")
	}
	select {
	case <-stream.closed:
	case <-time.After(2 * time.Second):
		t.Error("the stream outlived its sandbox")
	}
	select {
	case <-bc.closed:
	case <-time.After(2 * time.Second):
		t.Error("the browser connection outlived its sandbox")
	}
}

// A running sandbox shows its Sandbox Terminal, which fills its page beside
// the sidebar, and offers the Web Test Browser control in the Header (and
// none in any Pane strip).
func TestARunningSandboxShowsItsTerminal(t *testing.T) {
	first, second := gated("s1", "Research"), gated("s2", "Scraper")
	h := newHarness(t, []sandbox.Config{first, second})
	h.tt.Resize(1280, 900)
	h.d.view("s2").running = second
	h.runs("s1", "s2")
	whole := func(name string) {
		t.Helper()
		strip, ok := h.tt.Find("Pane 1")
		if !ok {
			t.Fatalf("a running sandbox shows %q", h.tt.Texts())
		}
		if strip.Y < HeaderHeight || strip.Y > HeaderHeight+40 {
			t.Errorf("Pane 1 of %s starts at %v, not right under a Header of %v", name, strip.Y, float32(HeaderHeight))
		}
		cards, ok1 := h.tt.Find(sidebarSandboxes)
		pane, ok2 := h.tt.Find("Pane 1 of " + name)
		if !ok1 || !ok2 || cards.X >= pane.X || pane.X > h.d.sidebarWidth.Peek()+8 || pane.X+pane.W < 1279 || pane.Y > HeaderHeight+2 || pane.Y+pane.H < 899 {
			t.Errorf("the sidebar is at %+v and Pane 1 of %s at %+v: %q", cards, name, pane, h.tt.Texts())
		}
		show, ok := h.tt.Find(showBrowserLabel)
		stop, ok2 := h.tt.Find("Stop")
		if !ok || !ok2 || show.Y+show.H > HeaderHeight+1 || show.X >= stop.X {
			t.Fatalf("the Header browser control for %s is at %+v (Stop at %+v), want inside Header before Stop: %q", name, show, stop, h.tt.Texts())
		}
		if _, inPane := h.tt.Find("Show Web Test Browser in Pane 1"); inPane {
			t.Errorf("a Pane strip still offers a browser control: %q", h.tt.Texts())
		}
	}
	whole("Research")
	if h.d.viewport != nil || h.tt.HasText(browserWaits) {
		t.Errorf("a browser shows before the Header control was clicked")
	}

	h.click("Scraper")
	whole("Scraper")
}

// The window's own title bar is hidden: the Header and the sidebar make
// room for the window's controls, which sit over the sidebar.
func TestHeaderMakesRoomForTheWindowsControls(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.tt.Resize(1280, 900)
	h.runs("s1")
	h.tt.SetTitleBar(ui.TitleBar{Left: 78, ControlsLeft: 24, Height: 28, Bottom: 52})
	section, ok := h.tt.Find(sidebarSandboxes)
	if !ok {
		t.Fatalf("no sidebar: %q", h.tt.Texts())
	}
	if section.Y < 52 {
		t.Errorf("the sidebar starts at %v, under the window's controls, which end at 52", section.Y)
	}
	// The Header is at the top, as high as it says, and the page starts
	// under it.
	for _, control := range []string{"Stop", "Setup", "Clone", "Destroy"} {
		if at, ok := h.tt.Find(control); !ok || at.Y < 0 || at.Y+at.H > HeaderHeight {
			t.Errorf("%s is at %+v, not in a Header of %v", control, at, float32(HeaderHeight))
		}
	}
	if pane, ok := h.tt.Find("Pane 1 of Research"); !ok || pane.Y < HeaderHeight {
		t.Errorf("the Sandbox Terminal is at %+v, over a Header of %v", pane, float32(HeaderHeight))
	}
}

// A sandbox is given Host Tools in its Setup, under the Shared Folder
// they run in: with no Shared Folder it has none, and what is added to
// their Wall is asked only where there are some.
func TestHostToolsInTheSetup(t *testing.T) {
	cfg := gated("s1", "Research")
	d := newDraft(cfg)
	if d.hostTools.Peek() || d.hostGPU.Peek() || d.hostMacName.Peek() {
		t.Errorf("a new sandbox's form gives it Host Tools: %+v", d)
	}
	// Set while the sandbox is given no Shared Folder, they are not the
	// sandbox's.
	d.hostTools.Set(true)
	d.hostGPU.Set(true)
	if back, errs := d.config(cfg); len(errs) != 0 || !reflect.DeepEqual(back.HostTools, sandbox.HostTools{}) {
		t.Errorf("with no Shared Folder the sandbox is given %+v (%v)", back.HostTools, errs)
	}
	d.folderChoice.Set("research")
	back, errs := d.config(cfg)
	if len(errs) != 0 || !reflect.DeepEqual(back.HostTools, sandbox.HostTools{Enabled: true, GPU: true}) || len(back.Validate()) != 0 {
		t.Errorf("in a Shared Folder the sandbox is given %+v (%v, %v)", back.HostTools, errs, back.Validate())
	}
	if again := newDraft(back); !again.hostTools.Peek() || !again.hostGPU.Peek() || again.hostMacName.Peek() {
		t.Errorf("a sandbox given Host Tools shows %+v", again)
	}
	// Without Host Tools nothing is added to a Wall.
	d.hostTools.Set(false)
	d.hostMacName.Set(true)
	if back, _ := d.config(cfg); !reflect.DeepEqual(back.HostTools, sandbox.HostTools{}) {
		t.Errorf("without Host Tools the sandbox is given %+v", back.HostTools)
	}

	h := newHarness(t, []sandbox.Config{cfg})
	if h.tt.HasText("Allow Mac programs in Shared Folder") {
		t.Fatalf("with no Shared Folder the Setup offers Host Tools: %q", h.tt.Texts())
	}
	h.giveFolder("research")
	if !h.tt.HasText("Allow Mac programs in Shared Folder") || h.tt.HasText("Allow GPU access") || h.tt.HasText("Allow this Mac's name") {
		t.Fatalf("with a Shared Folder the Setup shows %q", h.tt.Texts())
	}
	texts := h.told("About Host Tools")
	for _, want := range []string{
		"macos MCP server’s run tool",
		"Under the Host Tool Wall",
		"read system software, Homebrew and Allowed Applications",
		"write only in the Shared Folder and Host Tool Scratch",
		"no access to personal files, network, other programs or windows",
		"installed Homebrew packages and the Mac model and chip",
		"Writes can fill the disk",
		"avoid running them as programs",
	} {
		if !strings.Contains(texts, want) {
			t.Errorf("what is said of Host Tools lacks %q: %s", want, texts)
		}
	}
	// Host Tools see only the Allowed Applications named in Setup, not
	// the full contents of /Applications.
	if strings.Contains(texts, "which applications you have installed") || strings.Contains(texts, "whatever is installed") {
		t.Errorf("what is said of Host Tools still gives it /Applications: %s", texts)
	}
	h.park()
	h.click("Allow Mac programs in Shared Folder")
	if !h.tt.HasText("Allow GPU access") || !h.tt.HasText("Allow this Mac's name") {
		t.Fatalf("with Host Tools the Setup shows %q", h.tt.Texts())
	}
	if texts := h.told("About The GPU") + h.told("About This Mac's name"); !strings.Contains(texts, "through Metal and VideoToolbox") || !strings.Contains(texts, "This Mac’s name often contains your name") {
		t.Errorf("what is said of the GPU and the name: %s", texts)
	}
	h.park()
	h.click("Allow GPU access")
	saves := h.backend.saveCount()
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 })
	if got := h.backend.lastSaved()[0]; got.SharedFolder != "research" || !reflect.DeepEqual(got.HostTools, sandbox.HostTools{Enabled: true, GPU: true}) {
		t.Errorf("saved %+v", got)
	}

	// Given none again, the sandbox has no Host Tools, and their
	// switches are not shown.
	h.giveFolder(sharedFolderNone)
	if h.tt.HasText("Allow Mac programs in Shared Folder") {
		t.Errorf("with no Shared Folder the Setup still offers Host Tools: %q", h.tt.Texts())
	}
	h.click("Save")
	h.settle("the config to be saved again", func() bool { return h.backend.saveCount() == saves+2 })
	if got := h.backend.lastSaved()[0]; got.SharedFolder != "" || !reflect.DeepEqual(got.HostTools, sandbox.HostTools{}) {
		t.Errorf("with no Shared Folder again, saved %+v", got)
	}
}

// A sandbox's ACP Bridge is a switch of its Setup, under its Shared
// Folder, which it needs: switched on, it shows a control for each
// agent that speaks the protocol, the agent's glyph, which copies the
// command an ACP client starts in that agent's place. What it lets in
// and what it does not keep out is said behind its glyph.
func TestACPBridgeInTheSetup(t *testing.T) {
	cfg := gated("s1", "Research")
	d := newDraft(cfg)
	if d.acpBridge.Peek() {
		t.Errorf("a new sandbox's form gives it an ACP Bridge: %+v", d)
	}
	// Set while the sandbox is given no Shared Folder, it is not the
	// sandbox's.
	d.acpBridge.Set(true)
	if back, errs := d.config(cfg); len(errs) != 0 || back.ACPBridge {
		t.Errorf("with no Shared Folder the sandbox is given an ACP Bridge (%v)", errs)
	}
	d.folderChoice.Set("research")
	back, errs := d.config(cfg)
	if len(errs) != 0 || !back.ACPBridge || len(back.Validate()) != 0 {
		t.Errorf("in a Shared Folder the sandbox's ACP Bridge is %v (%v, %v)", back.ACPBridge, errs, back.Validate())
	}
	if again := newDraft(back); !again.acpBridge.Peek() {
		t.Errorf("a sandbox given an ACP Bridge shows %+v", again)
	}
	// It is the sandbox's with or without Host Tools.
	if back.HostTools.Enabled {
		t.Errorf("an ACP Bridge gave the sandbox Host Tools: %+v", back.HostTools)
	}
	// Check must restart a sandbox to apply a changed ACP Bridge.
	without := back
	without.ACPBridge = false
	if sameStart(back, without) {
		t.Error("a sandbox with an ACP Bridge and one without start the same")
	}

	h := newHarness(t, []sandbox.Config{cfg})
	if h.tt.HasText(acpBridgeLabel) {
		t.Fatalf("with no Shared Folder the Setup offers an ACP Bridge: %q", h.tt.Texts())
	}
	h.giveFolder("research")
	if !h.tt.HasText(acpBridgeLabel) || !h.tt.HasText("ACP Bridge") {
		t.Fatalf("with a Shared Folder the Setup shows %q", h.tt.Texts())
	}
	texts := h.told("About ACP Bridge")
	for _, want := range []string{
		"ACP clients such as Zed",
		"in this Shared Folder",
		"Install the agent and log in using a Terminal Session first",
		"claude-agent-acp and codex-acp respectively",
		"Copy a command below and use it to start the agent from the client",
		"Sessions outside this folder are refused",
		"cannot access client files, Mac terminals, client MCP servers or Mac paths outside the folder",
		"No Pane shows these agents",
		"Anything the client fetches or opens uses your Mac’s network directly",
		"agent-written files, including editor settings",
	} {
		if !strings.Contains(texts, want) {
			t.Errorf("what is said of the ACP Bridge lacks %q: %s", want, texts)
		}
	}
	// The glossary reserves these terms for other concepts.
	for _, never := range []string{"proxy", "gateway", "relay", "remote agent", "agent server", "connector", "adapter"} {
		if strings.Contains(strings.ToLower(acpBridgeHelp+acpBridgeLabel), never) {
			t.Errorf("what is said of the ACP Bridge says %q", never)
		}
	}
	h.park()

	// Until it is switched on, nothing copies a command.
	speaks := 0
	for _, a := range sandbox.KnownAgents {
		if err := h.tt.Click(copyCommandFor + a.Title); err == nil {
			t.Errorf("without an ACP Bridge the Setup copies the command for %s", a.Title)
		}
		if len(a.ACP) > 0 {
			speaks++
		}
	}
	if speaks == 0 {
		t.Fatal("no known agent speaks the protocol: the test would prove little")
	}
	h.click(acpBridgeLabel)
	// Each agent that speaks the protocol has its control, which is its
	// glyph and copies the backend's command for it.
	for _, a := range sandbox.KnownAgents {
		if len(a.ACP) == 0 {
			if err := h.tt.Click(copyCommandFor + a.Title); err == nil {
				t.Errorf("the Setup copies a command for %s, which does not speak the protocol", a.Title)
			}
			continue
		}
		if _, drawn := agentGlyphs[a.Executable]; !drawn {
			t.Errorf("%s has no glyph to copy its command by", a.Title)
		}
		h.tt.SetClipboard("")
		h.click(copyCommandFor + a.Title)
		if got, want := h.tt.Clipboard(), h.backend.ACPBridgeCommand("s1", a.Executable); got != want || !strings.HasSuffix(got, " acp-bridge s1 "+a.Executable) {
			t.Errorf("the control for %s copied %q, want %q", a.Title, got, want)
		}
	}
	saves := h.backend.saveCount()
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 })
	if got := h.backend.lastSaved()[0]; got.SharedFolder != "research" || !got.ACPBridge || got.HostTools.Enabled {
		t.Errorf("saved %+v", got)
	}

	// Given no Shared Folder again, the sandbox has no ACP Bridge, and
	// its switch is not shown.
	h.giveFolder(sharedFolderNone)
	if h.tt.HasText(acpBridgeLabel) {
		t.Errorf("with no Shared Folder the Setup still offers an ACP Bridge: %q", h.tt.Texts())
	}
	h.click("Save")
	h.settle("the config to be saved again", func() bool { return h.backend.saveCount() == saves+2 })
	if got := h.backend.lastSaved()[0]; got.SharedFolder != "" || got.ACPBridge {
		t.Errorf("with no Shared Folder again, saved %+v", got)
	}
}

// A sandbox's Allowed Applications are rows of its Setup, under its Host
// Tools: each a choice among the folders of this Mac's /Applications
// that no other row holds; one is added while a folder is left to name,
// and removed by its own glyph. They are the sandbox's only with Host
// Tools.
func TestAllowedApplicationsInTheSetup(t *testing.T) {
	cfg := gated("s1", "Research")
	d := newDraft(cfg)
	if len(d.applications.Peek()) != 0 {
		t.Errorf("a new sandbox's form gives it applications: %+v", d.applications.Peek())
	}
	d.folderChoice.Set("research")
	d.hostTools.Set(true)
	d.addApplication("Blender.app")
	d.addApplication("Xcode.app")
	back, errs := d.config(cfg)
	if want := (sandbox.HostTools{Enabled: true, Applications: []string{"Blender.app", "Xcode.app"}}); len(errs) != 0 || !reflect.DeepEqual(back.HostTools, want) || len(back.Validate()) != 0 {
		t.Errorf("the form gives the sandbox %+v (%v, %v)", back.HostTools, errs, back.Validate())
	}
	if again := newDraft(back); len(again.applications.Peek()) != 2 || again.applications.Peek()[0].name.Peek() != "Blender.app" || again.applications.Peek()[1].name.Peek() != "Xcode.app" {
		t.Errorf("a sandbox given two applications shows %+v", again.applications.Peek())
	}
	// Without Host Tools the sandbox has none of them.
	d.hostTools.Set(false)
	if back, _ := d.config(cfg); !reflect.DeepEqual(back.HostTools, sandbox.HostTools{}) {
		t.Errorf("without Host Tools the sandbox is given %+v", back.HostTools)
	}

	h := newHarness(t, []sandbox.Config{cfg})
	h.backend.mu.Lock()
	h.backend.applications = []string{"Blender.app", "Preview Tools", "Xcode.app"}
	h.backend.mu.Unlock()
	h.giveFolder("research")
	if h.tt.HasText("Allowed Applications") {
		t.Fatalf("without Host Tools the Setup shows %q", h.tt.Texts())
	}
	h.click("Allow Mac programs in Shared Folder")
	h.settle("the Mac's applications to be listed", func() bool {
		_, ok := h.tt.Find("Add Allowed Application")
		return ok
	})
	if !h.tt.HasText("Allowed Applications") || h.count("Allowed Application 1") != 0 {
		t.Fatalf("with Host Tools the Setup shows %q", h.tt.Texts())
	}
	texts := h.told("About Allowed Applications")
	for _, want := range []string{
		"folders in /Applications",
		"hides unlisted applications, including whether they are installed",
		"Xcode is optional",
		"command line tools work without it",
		"Symlinks in /Applications are excluded",
	} {
		if !strings.Contains(texts, want) {
			t.Errorf("what is said of the Allowed Applications lacks %q: %s", want, texts)
		}
	}
	h.park()

	// A row is added with the first folder no row holds, and offers
	// what the others do not hold.
	h.click("Add Allowed Application")
	h.click("Add Allowed Application")
	draft := h.d.view("s1").draft
	if apps := draft.applications.Peek(); len(apps) != 2 || apps[0].name.Peek() != "Blender.app" || apps[1].name.Peek() != "Preview Tools" {
		t.Fatalf("two rows added hold %+v", apps)
	}
	h.choose("Allowed Application 2", []string{"Preview Tools", "Xcode.app"}, "Xcode.app")
	if got := draft.applications.Peek()[1].name.Peek(); got != "Xcode.app" {
		t.Fatalf("the second row holds %q, want Xcode.app", got)
	}
	// With every folder named, there is none to add.
	h.click("Add Allowed Application")
	if apps := draft.applications.Peek(); len(apps) != 3 || apps[2].name.Peek() != "Preview Tools" {
		t.Fatalf("a third row holds %+v", apps)
	}
	if err := h.tt.Click("Add Allowed Application"); err == nil {
		t.Error("with every folder named the Setup still adds a row")
	}
	h.click("Remove Allowed Application 3")
	h.click("Remove Allowed Application 1")
	saves := h.backend.saveCount()
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 })
	if got, want := h.backend.lastSaved()[0].HostTools, (sandbox.HostTools{Enabled: true, Applications: []string{"Xcode.app"}}); !reflect.DeepEqual(got, want) {
		t.Errorf("saved %+v, want %+v", got, want)
	}

	// One that is in /Applications no longer is still shown, to be
	// removed: its row holds it.
	h.backend.mu.Lock()
	h.backend.applications = []string{"Blender.app"}
	h.backend.mu.Unlock()
	h.d.applicationsAt = time.Time{}
	h.d.maybeListApplications()
	h.tt.Frame()
	h.settle("the refreshed applications", func() bool {
		return slices.Equal(h.d.applications.Peek(), []string{"Blender.app"})
	})
	if draft.applications.Peek()[0].name.Peek() != "Xcode.app" || h.count("Allowed Application 1") == 0 {
		t.Errorf("a row whose folder is gone holds %+v", draft.applications.Peek())
	}
}

// A sandbox's Shared Folder is one choice of its Setup: none, one of the
// folders there are, or a new one, whose name is asked only then; with
// where the folder is and who else has it said beside it.
func TestASharedFolderInTheSetup(t *testing.T) {
	cfg := gated("s1", "Research")
	d := newDraft(cfg)
	if d.folderChoice.Peek() != sharedFolderNone || d.sharedFolder() != "" {
		t.Errorf("a new sandbox's form gives it the Shared Folder %q (%q)", d.sharedFolder(), d.folderChoice.Peek())
	}
	if back, errs := d.config(cfg); len(errs) != 0 || back.SharedFolder != "" {
		t.Errorf("with none chosen the sandbox is given %q (%v)", back.SharedFolder, errs)
	}
	d.folderChoice.Set(sharedFolderNew)
	d.newFolder.Set(" research ")
	back, errs := d.config(cfg)
	if len(errs) != 0 || back.SharedFolder != "research" {
		t.Errorf("a new folder's name reads back as %q (%v)", back.SharedFolder, errs)
	}
	if again := newDraft(back); again.folderChoice.Peek() != "research" || again.newFolder.Peek() != "" {
		t.Errorf("a sandbox given a Shared Folder shows the choice %q", again.folderChoice.Peek())
	}
	// A new folder with no name is not none: it is asked for.
	d.newFolder.Set("  ")
	if _, errs := d.config(cfg); len(errs) != 1 || errs[0].Field != sandbox.FieldSharedFolder {
		t.Errorf("a new folder with no name is read with the errors %v", errs)
	}
	// What a name typed earlier was is nothing once another is chosen.
	d.folderChoice.Set(sharedFolderNone)
	d.newFolder.Set("research")
	if back, errs := d.config(cfg); len(errs) != 0 || back.SharedFolder != "" {
		t.Errorf("with none chosen after a name was typed the sandbox is given %q (%v)", back.SharedFolder, errs)
	}

	h := newHarness(t, []sandbox.Config{cfg, gated("s2", "Builds")})
	h.onDisk("notes")
	v := h.d.view("s1")
	// The part is there, after the network, with one choice and no name
	// to type before a new folder is asked for.
	if !h.tt.HasText(sectionSharedFolder) || h.tt.HasText(newSharedFolderName) {
		t.Fatalf("the Setup shows %q", h.tt.Texts())
	}
	if at, ok := h.tt.Find(sharedFolderField); !ok {
		t.Fatalf("the Setup has no field for the Shared Folder: %q", h.tt.Texts())
	} else if network, _ := h.tt.Find("Resolver"); at.Y < network.Y {
		t.Errorf("the Shared Folder's field is at %v, above the network's last field at %v", at.Y, network.Y)
	}
	texts := h.told("About "+sharedFolderField) + h.told("About Memory (GB)")
	for _, want := range []string{
		"/workspace/shared, beside its own Home at /workspace",
		"Select an existing Shared Folder or choose New folder… and enter a name",
		"/Users/Shared/zeolite/shared.noindex/<name>",
		"can read and write all its files",
		"Home (/workspace) uses the VM’s disk, has no separate size limit and survives stops",
	} {
		if !strings.Contains(texts, want) {
			t.Errorf("the form does not say %q: %s", want, texts)
		}
	}
	h.park()

	// The choice offers none, the folders that are there and a new one,
	// with nothing typed: the sidebar names the folder once, and the
	// choice besides.
	named := func() int { return strings.Count("|"+strings.Join(h.tt.Texts(), "|")+"|", "|notes|") }
	if n := named(); n != 1 {
		t.Fatalf("before the choice is opened the folder on the disk shows %d times: %q", n, h.tt.Texts())
	}
	h.click(sharedFolderChoice)
	h.settle("the folder on the disk to be offered", func() bool {
		return named() == 2 && h.count(sharedFolderNew) == 1 && h.count(sharedFolderNone) >= 1
	})
	h.tt.Key(0, ui.KeyEscape)
	h.tt.Frame()

	// One that is there is chosen, and is the sandbox's.
	saves := h.backend.saveCount()
	h.giveFolder("notes")
	if h.tt.HasText(newSharedFolderName) {
		t.Errorf("with a folder chosen the Setup asks for a new one's name: %q", h.tt.Texts())
	}
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 })
	if got := h.backend.lastSaved(); got[0].SharedFolder != "notes" || got[1].SharedFolder != "" {
		t.Errorf("saved %+v", got)
	}

	// A new one is named under the choice. A name that is not one is an
	// error on the field, as no name is, and nothing is saved.
	h.giveFolder("My Folder")
	h.click("Save")
	if !h.tt.HasText("A Shared Folder's name is 1 to 32 lower-case letters, digits or hyphens, such as research") {
		t.Errorf("a bad name is not refused on its field: %q", h.tt.Texts())
	}
	h.replace(newSharedFolderName, "")
	h.click("Save")
	if !h.tt.HasText("Name the new Shared Folder, or choose None") {
		t.Errorf("a new folder with no name is not refused on its field: %q", h.tt.Texts())
	}
	if h.backend.saveCount() != saves+1 || h.d.configs[0].SharedFolder != "notes" {
		t.Error("a config with a bad Shared Folder's name was saved")
	}

	h.replace(newSharedFolderName, "research")
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+2 })
	if got := h.backend.lastSaved(); got[0].SharedFolder != "research" || got[1].SharedFolder != "" {
		t.Errorf("saved %+v", got)
	}
	// Saved, the new folder is one of those there are: it is the choice,
	// and no name is asked for.
	h.tt.Frame()
	if v.draft.folderChoice.Peek() != "research" || v.draft.newFolder.Peek() != "" || h.tt.HasText(newSharedFolderName) {
		t.Errorf("after the new folder was saved the choice is %q, the name %q: %q", v.draft.folderChoice.Peek(), v.draft.newFolder.Peek(), h.tt.Texts())
	}

	// None: the sandbox is given no Shared Folder.
	h.giveFolder(sharedFolderNone)
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+3 })
	if got := h.backend.lastSaved(); got[0].SharedFolder != "" {
		t.Errorf("saved %+v", got)
	}
}

// giveFolder gives the sandbox shown a Shared Folder in its Setup, or
// none: one of the choices by choosing it, and any other name as a new
// folder's.
func (h *harness) giveFolder(name string) {
	h.t.Helper()
	choices := append(append([]string{sharedFolderNone}, h.d.sharedFolderNames()...), sharedFolderNew)
	if slices.Contains(choices, name) {
		h.choose(sharedFolderChoice, choices, name)
		return
	}
	h.choose(sharedFolderChoice, choices, sharedFolderNew)
	h.replace(newSharedFolderName, name)
}

// Sandboxes that name the same Shared Folder work in it together: a
// second one is given it as the first was, and a copy keeps the name.
func TestSeveralSandboxesAreGivenOneSharedFolder(t *testing.T) {
	first := gated("s1", "Research")
	first.SharedFolder = "research"
	h := newHarness(t, []sandbox.Config{first, gated("s2", "Builds")})
	h.click("Builds")
	saves := h.backend.saveCount()
	h.giveFolder("research")
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 && h.tt.HasText("Saved.") })
	if got := h.backend.lastSaved(); got[0].SharedFolder != "research" || got[1].SharedFolder != "research" {
		t.Errorf("saved %+v", got)
	}
	if !h.tt.HasText("Saved.") {
		t.Errorf("a second sandbox was not given the Shared Folder: %q", h.tt.Texts())
	}

	h.d.clone("s1")
	if c := h.d.configs[2]; c.SharedFolder != "research" || c.ID == "s1" {
		t.Errorf("the copy is %+v", c)
	}
}

// onDisk puts Shared Folders on the fake Mac's disk, and has the
// dashboard list them, as it does when the window opens.
func (h *harness) onDisk(names ...string) {
	h.t.Helper()
	h.backend.mu.Lock()
	h.backend.folders = names
	h.backend.mu.Unlock()
	h.d.listSharedFolders()
	h.settle("the Shared Folders on the disk", func() bool { return slices.Equal(h.d.folders, names) })
}

// A Shared Folder has a page: where it is, the sandboxes given it, and
// Delete, which asks first and is refused while a sandbox mounts it.
func TestSharedFolderPage(t *testing.T) {
	first, second := gated("s1", "Research"), gated("s2", "Builds")
	first.SharedFolder, second.SharedFolder = "research", "research"
	h := newHarness(t, []sandbox.Config{first, second, gated("s3", "Alone")})
	h.tt.Resize(1280, 900)
	h.onDisk("old", "research")
	// Each Shared Folder has a row in the sidebar, under the sandboxes'
	// Cards, which stand as they were made whatever folder each is
	// given: no row is set in from another.
	if got := h.order(sidebarSandboxes, "Research", "Builds", "Alone", sidebarSharedFolders, "old", "research"); got != "Sandboxes Research Builds Alone Shared Folders old research" {
		t.Fatalf("the sidebar stands in the order %q: %q", got, h.tt.Texts())
	}
	given, _ := h.tt.Find("Builds")
	alone, _ := h.tt.Find("Alone")
	if given.X != alone.X {
		t.Errorf("a sandbox given a folder is at %v, and a sandbox given none at %v", given.X, alone.X)
	}
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateOpen}})

	h.click("research")
	const path = "/Users/Shared/zeolite/shared.noindex/research"
	texts := strings.Join(h.tt.Texts(), "|")
	for _, want := range []string{"Shared Folder|research", path, "GATE OPEN|Research", "STOPPED|Builds"} {
		if !strings.Contains(texts, want) {
			t.Errorf("the page lacks %q: %s", want, texts)
		}
	}
	// A sandbox that is not given the folder is in the sidebar, and not
	// on the page.
	if n := strings.Count(texts, "Alone"); n != 1 {
		t.Errorf("a sandbox that is not given the folder shows %d times: %s", n, texts)
	}

	h.click("Copy Path")
	if got := h.tt.Clipboard(); got != path {
		t.Errorf("Copy Path copied %q", got)
	}
	h.click("Show in Finder")
	h.settle("the folder to be shown in the Finder", func() bool { return h.backend.wasShown() == "research" })

	// Delete asks, and Cancel deletes nothing.
	h.click("Delete")
	h.settle("the question", func() bool { return h.tt.HasText("Delete the Shared Folder “research”?") })
	if !h.tt.HasText("Permanently deletes all files in this Shared Folder. Sandboxes using it will get a fresh empty folder on next start.") {
		t.Errorf("the question does not say what goes: %q", h.tt.Texts())
	}
	h.tt.Key(0, ui.KeyEnter)
	h.settle("the question to go", func() bool { return !h.tt.HasText("Delete the Shared Folder “research”?") })
	if got := h.backend.done(0); len(got) != 0 {
		t.Fatalf("Enter asked the backend to %v", got)
	}

	// While a sandbox mounts the folder the backend refuses, and the
	// folder stays.
	h.backend.removeErr = errors.New("Shared Folder is in use by a running sandbox. Stop those sandboxes first.")
	h.click("Delete")
	h.settle("the question", func() bool { return h.tt.HasText("Delete the Shared Folder “research”?") })
	h.click("Delete")
	h.settle("the refusal", func() bool {
		return h.tt.HasText("The Shared Folder was not deleted: Shared Folder is in use by a running sandbox. Stop those sandboxes first.")
	})
	if h.backend.wasRemoved() != "" || !slices.Contains(h.d.folders, "research") {
		t.Fatalf("a folder that a sandbox mounts was deleted: %q", h.d.folders)
	}

	// Once nothing mounts it, it is deleted. Sandboxes still name it: its
	// page stays, and says that it is not on the disk.
	h.backend.removeErr = nil
	h.click("Delete")
	h.settle("the question", func() bool { return h.tt.HasText("Delete the Shared Folder “research”?") })
	h.click("Delete")
	h.settle("the folder to be deleted", func() bool { return h.backend.wasRemoved() == "research" && !slices.Contains(h.d.folders, "research") })
	if !strings.Contains(h.told("About this Shared Folder"), "This folder will be created when a sandbox using it starts.") {
		t.Errorf("the page of a folder that is not on the disk does not say so: %q", h.tt.Texts())
	}
	if h.tt.HasText("The Shared Folder was not deleted") || slices.Contains(h.d.folders, "research") {
		t.Errorf("after the folder was deleted the page shows %q", h.tt.Texts())
	}

	// A start makes it again.
	h.click("Research")
	h.click("Stop")
	h.settle("the sandbox to stop", func() bool {
		return h.d.view("s1").status.State == sandbox.StateStopped && h.tt.HasText(sectionNetwork)
	})
	h.click("Start")
	h.settle("the folder to be on the disk again", func() bool { return slices.Contains(h.d.folders, "research") })

	// A folder no sandbox is given says so, and is gone from the sidebar
	// once it is deleted.
	h.click("old")
	if !h.tt.HasText("No sandbox uses this Shared Folder. Select it in a sandbox's Setup.") {
		t.Errorf("a folder no sandbox is given shows %q", h.tt.Texts())
	}
	h.click("Delete")
	h.settle("the question", func() bool { return h.tt.HasText("Delete the Shared Folder “old”?") })
	if strings.Contains(strings.Join(h.tt.Texts(), "|"), "fresh empty folder") {
		t.Error("the question speaks of sandboxes the folder is not given to")
	}
	h.click("Delete")
	h.settle("the folder to be gone", func() bool { return h.backend.wasRemoved() == "research old" && !slices.Contains(h.tt.Texts(), "old") })
	if _, ok := sharedFolderOf(h.d.selected.Peek()); ok || h.d.folderViews["old"] != nil {
		t.Errorf("after its folder was deleted the page shows %q", h.d.selected.Peek())
	}
}

// Destroying a sandbox stops it, deletes its Home and forgets it. The
// Shared Folder it was given stays: it is deleted from its own page, and
// by nothing else.
func TestDestroyLeavesTheSharedFolder(t *testing.T) {
	shared := gated("s1", "Research")
	shared.SharedFolder = "research"
	h := newHarness(t, []sandbox.Config{shared, gated("s2", "Builds")})
	h.onDisk("research")

	h.click("Destroy")
	h.settle("the question", func() bool { return h.tt.HasText("Destroy “Research”?") })
	if !h.tt.HasText("Deletes this sandbox’s Setup and Home (/workspace), including installed agents and logins. Shared Folder “research” will be kept.") {
		t.Errorf("the question does not say the Home goes and the Shared Folder stays: %q", h.tt.Texts())
	}
	h.click("Cancel")
	h.d.destroy("s1")
	h.settle("the sandbox to be forgotten", func() bool { return len(h.backend.lastSaved()) == 1 })
	if got := h.backend.done(0); strings.Join(got, ", ") != "stop s1, remove-home s1, remove-scratch s1, save" {
		t.Errorf("the backend was asked to %v", got)
	}

	// A sandbox without one has a question that does not speak of one.
	h.tt.Frame()
	h.click("Destroy")
	h.settle("the question", func() bool { return h.tt.HasText("Destroy “Builds”?") })
	if strings.Contains(strings.Join(h.tt.Texts(), "|"), "will be kept") {
		t.Error("the question speaks of a Shared Folder the sandbox is not given")
	}
	h.click("Cancel")
	h.d.destroy("s2")
	h.settle("the sandbox to be forgotten", func() bool { return len(h.backend.lastSaved()) == 0 && len(h.backend.done(0)) == 8 })

	// With no sandbox left, the folder is still there to be seen and
	// deleted.
	h.settle("the folder's page", func() bool {
		return strings.Contains(strings.Join(h.tt.Texts(), "|"), "Shared Folder|research|Delete")
	})
	if h.backend.wasRemoved() != "" || h.tt.HasText("No sandboxes yet") {
		t.Errorf("after every sandbox was destroyed the window shows %q; removed %q", h.tt.Texts(), h.backend.wasRemoved())
	}
}

// A sandbox whose Home could not be deleted is not forgotten: its Home
// is still in the VM, and the sandbox is what names it. The window says
// why, and nothing is saved. While it is being destroyed, and while it
// starts or stops, a sandbox cannot be destroyed again.
func TestASandboxWhoseHomeIsNotDeletedIsKept(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.backend.homeErr = errors.New("the VM is not available")
	h.d.destroy("s1")
	// Under way: Destroy is not offered a second time.
	h.tt.Frame()
	if err := h.tt.Click("Destroy"); err == nil {
		h.tt.Frame()
		if h.d.destroyingID != "" {
			t.Error("Destroy was offered while the sandbox was being destroyed")
		}
	}
	h.settle("the refusal", func() bool {
		return h.tt.HasText("Could not destroy sandbox: failed to delete Home: the VM is not available")
	})
	if len(h.d.configs) != 1 || h.d.configs[0].ID != "s1" || h.d.selected.Peek() != "s1" {
		t.Errorf("after a Home that could not be deleted the sandboxes are %+v, and %q is shown", h.d.configs, h.d.selected.Peek())
	}
	if got := strings.Join(h.backend.done(0), ", "); got != "stop s1, remove-home s1" {
		t.Errorf("the backend was asked to %s: nothing is saved of a sandbox that is kept", got)
	}

	// Nor is one whose Host Tool Scratch could not be deleted: it is on
	// this Mac's disk, and the sandbox is what names it.
	h.backend.homeErr, h.backend.scratchErr = nil, errors.New("the sandbox's Host Tools are running")
	h.d.destroy("s1")
	h.settle("the second refusal", func() bool {
		return h.tt.HasText("Could not destroy sandbox: failed to delete Host Tool Scratch: the sandbox's Host Tools are running")
	})
	if got := strings.Join(h.backend.done(2), ", "); len(h.d.configs) != 1 || got != "stop s1, remove-home s1, remove-scratch s1" {
		t.Errorf("after a Scratch that could not be deleted the sandboxes are %+v, and the backend was asked to %s", h.d.configs, got)
	}

	// Once both can be deleted, it is destroyed.
	h.backend.scratchErr = nil
	h.d.destroy("s1")
	h.settle("the sandbox to be forgotten", func() bool { return len(h.d.configs) == 0 })
	if got := strings.Join(h.backend.done(5), ", "); got != "stop s1, remove-home s1, remove-scratch s1, save" {
		t.Errorf("the backend was asked to %s", got)
	}

	// A sandbox that is starting is not destroyed under its start.
	h = newHarness(t, []sandbox.Config{gated("s2", "Builds")})
	h.d.view("s2").busy = true
	h.d.touch()
	h.d.destroy("s2")
	h.tt.Frame()
	if len(h.backend.done(0)) != 0 || len(h.d.configs) != 1 {
		t.Errorf("a busy sandbox was destroyed: the backend was asked to %v", h.backend.done(0))
	}
}

// A sandbox's ID names its containers and its Home: it keeps its shape,
// which is also how a test's Home is told from the app's.
func TestASandboxsIDKeepsItsShape(t *testing.T) {
	seen := map[string]bool{}
	for range 50 {
		id := newID()
		if len(id) != 11 || id[0] != 's' || strings.Trim(id[1:], "0123456789abcdef") != "" || !sandbox.ValidID(id) {
			t.Fatalf("a new sandbox's ID is %q, want s and ten hexadecimal digits", id)
		}
		if seen[id] {
			t.Fatalf("the ID %q was made twice", id)
		}
		seen[id] = true
	}
}

// The form's Allowed Interfaces are rows: an Interface each, with what
// the probe may see there, in the order of preference.
func TestAllowedInterfacesInTheForm(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{
		{Name: "utun4", ExpectedExitAddresses: []string{"203.0.114.7", "198.51.101.9"}},
		{Name: "en0", AnyExitAddress: true},
	}
	d := newDraft(cfg)
	if ifcs := d.interfaces.Peek(); len(ifcs) != 2 || ifcs[0].exits.Peek() != "203.0.114.7, 198.51.101.9" || ifcs[0].expect.Peek() != expectListed || ifcs[1].expect.Peek() != expectAny {
		t.Fatalf("the rows are %+v, %+v", ifcs[0], ifcs[1])
	}
	back, errs := d.config(cfg)
	if len(errs) != 0 || len(back.AllowedInterfaces) != 2 || back.AllowedInterfaces[0].Name != "utun4" || len(back.AllowedInterfaces[0].ExpectedExitAddresses) != 2 || !back.AllowedInterfaces[1].AnyExitAddress {
		t.Errorf("the rows read back as %+v (%v)", back.AllowedInterfaces, errs)
	}
	// Each of the three expectations is a row's, and reads back as it was.
	three := gated("s3", "Three")
	three.AllowedInterfaces = []sandbox.AllowedInterface{
		{Name: "utun9", AnyExitAddressButPhysical: true},
		{Name: "utun4", ExpectedExitAddresses: []string{"203.0.114.7"}},
		{Name: "en0", AnyExitAddress: true},
	}
	rows := newDraft(three)
	if got := rows.interfaces.Peek()[0].expect.Peek() + "|" + rows.interfaces.Peek()[1].expect.Peek() + "|" + rows.interfaces.Peek()[2].expect.Peek(); got != "Any non-physical|Listed addresses|Any exit address" {
		t.Fatalf("the rows expect %s", got)
	}
	if back, errs := rows.config(three); len(errs) != 0 || !reflect.DeepEqual(back.AllowedInterfaces, three.AllowedInterfaces) || len(back.Validate()) != 0 {
		t.Errorf("the three expectations read back as %+v (%v, %v)", back.AllowedInterfaces, errs, back.Validate())
	}
	// What was typed as addresses is kept in the row while it expects
	// something else, and is no part of the config then: a row never
	// says two things.
	rows.interfaces.Peek()[1].expect.Set(expectAnyButPhysical)
	if back, _ := rows.config(three); len(back.AllowedInterfaces[1].ExpectedExitAddresses) != 0 || !back.AllowedInterfaces[1].AnyExitAddressButPhysical || back.AllowedInterfaces[1].AnyExitAddress || len(back.Validate()) != 0 {
		t.Errorf("a row with addresses typed that expects any but physical reads as %+v (%v)", back.AllowedInterfaces[1], back.Validate())
	}
	rows.interfaces.Peek()[1].expect.Set(expectListed)
	if back, _ := rows.config(three); len(back.AllowedInterfaces[1].ExpectedExitAddresses) != 1 || back.AllowedInterfaces[1].AnyExitAddressButPhysical {
		t.Errorf("chosen back, the row reads as %+v", back.AllowedInterfaces[1])
	}
	// A new sandbox has one row to type in, which is no Interface until
	// something is typed.
	fresh := newDraft(sandbox.NewConfig("s9", "Fresh"))
	if len(fresh.interfaces.Peek()) != 1 {
		t.Fatalf("a new sandbox's form has %d rows", len(fresh.interfaces.Peek()))
	}
	if back, _ := fresh.config(sandbox.NewConfig("s9", "Fresh")); len(back.AllowedInterfaces) != 0 {
		t.Errorf("an empty row was read as the Interface %+v", back.AllowedInterfaces)
	}

	h := newHarness(t, []sandbox.Config{cfg})
	v := h.d.view("s1")
	// A row names its way out as the system does, where the system has a
	// name for it, and the form has no other word for what it is.
	texts := strings.Join(h.tt.Texts(), "|")
	for _, want := range []string{"Interfaces", "Interface 1|" + ifaceTunnel, "Interface 2|" + ifaceWiFi, "Add Interface"} {
		if !strings.Contains(texts, want) {
			t.Errorf("the form does not say %q: %s", want, texts)
		}
	}
	// What there is to know of the rows is said by their glyph.
	help := h.told("About Interfaces")
	for _, want := range []string{
		"Allowed Interfaces in priority order",
		"menu lists Interfaces that are up",
		"physical only",
		"any non-physical exit address",
		"probe Wi-Fi and Ethernet",
		"lock the gate while physical exit addresses are unknown",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("what is said about the rows lacks %q: %s", want, help)
		}
	}

	// A row is added, which holds nothing until a way out is chosen for
	// it among this Mac's.
	h.click("Add Interface")
	if ifcs := v.draft.interfaces.Peek(); len(ifcs) != 3 || ifcs[2].name.Peek() != "" || h.count(chooseInterface) != 1 {
		t.Fatalf("after a row was added there are %d rows: %q", len(ifcs), h.tt.Texts())
	}
	h.choose("Interface 3", ifaceChoices, ifaceUSB)
	if got := v.draft.interfaces.Peek()[2].name.Peek(); got != "en7" {
		t.Fatalf("after %q was chosen the row names %q", ifaceUSB, got)
	}
	h.replace("Expected exit addresses for Interface 3", "192.168.1.77")
	saves := h.backend.saveCount()
	// It is moved up twice: it keeps what was typed in it, and is the
	// most preferred.
	added := v.draft.interfaces.Peek()[2]
	h.click("Move Interface 3 up")
	h.click("Move Interface 2 up")
	order := func() string {
		var names []string
		for _, row := range v.draft.interfaces.Peek() {
			names = append(names, row.name.Peek())
		}
		return strings.Join(names, " ")
	}
	if order() != "en7 utun4 en0" || v.draft.interfaces.Peek()[0] != added || added.exits.Peek() != "192.168.1.77" {
		t.Fatalf("after moving the new row up twice the rows are %q; the row holds %+v", order(), added)
	}
	// An address that is not public is an error on the field, and nothing
	// is saved.
	h.click("Save")
	if !h.tt.HasText("Not saved: see the fields marked above.") || h.backend.saveCount() != saves {
		t.Fatalf("a row with an exit address that is not public was saved: %q", h.tt.Texts())
	}
	if texts := strings.Join(h.tt.Texts(), "|"); !strings.Contains(texts, `en7: "192.168.1.77": not a public address`) {
		t.Errorf("the error does not name the way out and the address it is about: %s", texts)
	}
	h.replace("Expected exit addresses for Interface 1", "203.0.114.50")
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 })
	got := h.backend.lastSaved()[0].AllowedInterfaces
	if len(got) != 3 || got[0].Name != "en7" || len(got[0].ExpectedExitAddresses) != 1 || got[0].ExpectedExitAddresses[0] != "203.0.114.50" || got[0].AnyExitAddress || got[1].Name != "utun4" || got[2].Name != "en0" {
		t.Fatalf("saved the Interfaces %+v", got)
	}

	// A row is removed, and the others keep their order.
	h.click("Remove Interface 2")
	if order() != "en7 en0" {
		t.Errorf("after the second row was removed the rows are %q", order())
	}

	// What a row expects is chosen from three. The addresses are asked
	// for only while it expects these addresses; what was typed stays in
	// the row, and is saved only then.
	choose := func(row int, expect string) {
		t.Helper()
		h.choose("Expected exit address for Interface "+strconv.Itoa(row), expectations, expect)
		if got := v.draft.interfaces.Peek()[row-1].expect.Peek(); got != expect {
			t.Fatalf("after choosing %q, way out %d expects %q", expect, row, got)
		}
	}
	choose(1, expectAnyButPhysical)
	if _, asked := h.tt.Find("Expected exit addresses for Interface 1"); asked || v.draft.interfaces.Peek()[0].exits.Peek() != "203.0.114.50" {
		t.Errorf("a row that expects any but physical asks for addresses, or lost them: %q; %q", v.draft.interfaces.Peek()[0].exits.Peek(), h.tt.Texts())
	}
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+2 })
	got = h.backend.lastSaved()[0].AllowedInterfaces
	if len(got) != 2 || !got[0].AnyExitAddressButPhysical || got[0].AnyExitAddress || len(got[0].ExpectedExitAddresses) != 0 || !got[1].AnyExitAddress {
		t.Fatalf("saved the Interfaces %+v", got)
	}
	choose(1, expectAny)
	choose(2, expectAnyButPhysical)
	choose(1, expectListed)
	if _, asked := h.tt.Find("Expected exit addresses for Interface 1"); !asked {
		t.Errorf("a row that expects these addresses again does not ask for them: %q", h.tt.Texts())
	}
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+3 })
	got = h.backend.lastSaved()[0].AllowedInterfaces
	if len(got) != 2 || got[0].Expectations() != 1 || len(got[0].ExpectedExitAddresses) != 1 || got[0].ExpectedExitAddresses[0] != "203.0.114.50" || !got[1].AnyExitAddressButPhysical || got[1].AnyExitAddress {
		t.Fatalf("saved the Interfaces %+v", got)
	}

	// A copy has rows of its own.
	h.d.clone("s1")
	copied := h.d.configs[1].AllowedInterfaces
	copied[0].ExpectedExitAddresses[0] = "198.51.101.200"
	if h.d.configs[0].AllowedInterfaces[0].ExpectedExitAddresses[0] == "198.51.101.200" {
		t.Error("a copy shares its Allowed Interfaces with the sandbox it was copied from")
	}
}

// An Interface is chosen among this Mac's, each named as the system names
// it where it has a title for it, and what is saved is the interface's
// name. Before one is chosen the sandbox has none, and is not saved.
func TestAnInterfaceIsChosenByWhatTheSystemCallsIt(t *testing.T) {
	h := newHarness(t, []sandbox.Config{sandbox.NewConfig("s1", "Fresh")})
	v := h.d.view("s1")
	saves := h.backend.saveCount()
	if h.count(chooseInterface) != 1 || len(v.draft.interfaces.Peek()) != 1 {
		t.Fatalf("a new sandbox's form shows %q", h.tt.Texts())
	}
	h.click("Save")
	if !h.tt.HasText("Select an Interface") || h.backend.saveCount() != saves {
		t.Fatalf("a sandbox with no way out was saved: %q", h.tt.Texts())
	}

	// What is offered is what this Mac has now: the system's title and
	// the name of each, and no address of this Mac's.
	h.click("Interface 1")
	h.settle("this Mac's Interfaces to be offered", func() bool {
		return h.count(ifaceWiFi) == 1 && h.count(ifaceTunnel) == 1 && h.count(ifaceUSB) == 1
	})
	h.tt.Key(0, ui.KeyEscape)
	h.tt.Frame()
	h.choose("Interface 1", ifaceChoices, ifaceWiFi)
	if got := v.draft.interfaces.Peek()[0].name.Peek(); got != "en0" || h.count(chooseInterface) != 0 {
		t.Fatalf("after %q was chosen the row names %q: %q", ifaceWiFi, got, h.tt.Texts())
	}
	h.choose("Expected exit address for Interface 1", expectations, expectAny)
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 })
	if got := h.backend.lastSaved()[0].AllowedInterfaces; len(got) != 1 || got[0].Name != "en0" || !got[0].AnyExitAddress {
		t.Errorf("saved the Interfaces %+v", got)
	}

	// Another is chosen in its place.
	h.choose("Interface 1", ifaceChoices, ifaceTunnel)
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+2 })
	if got := h.backend.lastSaved()[0].AllowedInterfaces; len(got) != 1 || got[0].Name != "utun4" {
		t.Errorf("saved the Interfaces %+v", got)
	}
}

// A Card says its sandbox's facts to whoever rests the pointer on it:
// its state alone while it does not run, and while it runs its gate and
// its workstation.
func TestTheCardSaysTheGatesFacts(t *testing.T) {
	gate := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{gate, gated("s2", "Idle"), gated("s3", "Broken")})
	h.tt.Resize(1280, 900)
	if facts := h.facts("Research"); facts != "State|STOPPED" {
		t.Errorf("a stopped sandbox's Card says %s", facts)
	}
	// One that was never shown says as much.
	if facts := h.facts("Idle"); facts != "State|STOPPED" || h.d.views["s2"] != nil {
		t.Errorf("the Card of a sandbox that was never shown says %s", facts)
	}

	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateOpen, ExitAddress: "203.0.114.7"}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{Open: true, Interface: "en0", InterfaceChange: 1, ExitAddress: "203.0.114.7", ProbeLatency: 83 * time.Millisecond, PacketsPassed: 4211, PacketsRejected: 3}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{Clock: "2026-11-18T09:30:00Z", Browser: sandbox.BrowserState{Error: "chromium exited"}}})
	h.tt.Frame()
	const want = "State|GATE OPEN [203.0.114.7]|Interface|en0|Exit address|203.0.114.7|Expected|203.0.114.7|Probe latency|83 ms|Packets|4211 passed, 3 rejected|Sandbox clock|2026-11-18T09:30:00Z|Web Test Browser|not ready"
	if facts := h.facts("Research"); facts != want {
		t.Errorf("a running sandbox's Card says\n%s\nwant\n%s", facts, want)
	}
	// The facts are beside the Card, in the page's column, and go when
	// the pointer does.
	h.rest("Research")
	card, _ := h.tt.Find("Research")
	fact, shown := h.tt.Find("Probe latency")
	if !shown || fact.X < h.d.sidebarWidth.Peek() || fact.Y < card.Y-20 || fact.Y > card.Y+200 {
		t.Errorf("the Card is at %+v and its facts at %+v", card, fact)
	}
	h.park()
	if h.tt.HasText("Probe latency") {
		t.Errorf("with the pointer elsewhere the window still shows the facts: %q", h.tt.Texts())
	}

	h.d.Apply(sandbox.Update{SandboxID: "s3", Status: &sandbox.Status{State: sandbox.StateError, Error: "the image could not be built"}})
	h.tt.Frame()
	if facts := h.facts("Broken"); facts != "State|ERROR|Error|the image could not be built" {
		t.Errorf("the Card of a sandbox that failed says %s", facts)
	}
}

// A forged WorkstationStatus cannot inject arbitrary words into Card facts,
// Header glyphs, or Pane strips; only RFC3339 clocks, known agents, and
// app-owned browser status phrases are shown. MCP call summaries are
// single-line sanitized and dropped entries are cleared from the backing array.
func TestForgedWorkstationStatusWritesNoWordsToTheWindow(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.tt.Resize(1280, 900)
	v := h.d.view("s1")
	v.running = cfg
	h.runs("s1")

	heldID := v.panes[0].session.id
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{
		Clock: "forged-clock-words",
		Sessions: []sandbox.SessionState{
			{ID: heldID, Agent: "forged-agent-words"},
		},
		Browser: sandbox.BrowserState{Error: "forged-browser-words"},
	}})
	h.tt.Frame()

	forged := []string{"forged-clock-words", "forged-agent-words", "forged-browser-words"}
	texts := strings.Join(h.tt.Texts(), "\n")
	for _, bad := range forged {
		if strings.Contains(texts, bad) {
			t.Errorf("window text contains forged %q: %s", bad, texts)
		}
	}
	var factStrings []string
	for _, f := range v.facts() {
		factStrings = append(factStrings, f.label+"="+f.value)
		for _, bad := range forged {
			if strings.Contains(f.label, bad) || strings.Contains(f.value, bad) {
				t.Errorf("Card fact %+v contains forged %q", f, bad)
			}
		}
	}
	joinedFacts := strings.Join(factStrings, "|")
	if !strings.Contains(joinedFacts, "Sandbox clock=…") {
		t.Errorf("invalid clock did not fall back to ellipsis: %s", joinedFacts)
	}
	if !strings.Contains(joinedFacts, sandbox.BrowserTitle+"=not ready") {
		t.Errorf("forged browser error did not map to app-owned wording: %s", joinedFacts)
	}
	if len(v.agentSessions()) != 0 {
		t.Errorf("unknown agent created %d Agent Sessions", len(v.agentSessions()))
	}

	// Known app-owned browser phrases map cleanly without leaking exit details.
	for in, want := range map[string]string{
		"it did not start":              "it did not start",
		"it exited":                     "it exited",
		"it exited: signal forged":      "it exited",
		"not accepting connections yet": "not accepting connections yet",
		"anything else":                 "not ready",
	} {
		if got := browserStatus(sandbox.BrowserState{Error: in}); got != want {
			t.Errorf("browserStatus(%q) = %q, want %q", in, got, want)
		}
	}

	// MCPCall newlines/control chars are sanitized and dropped backing elements are zeroed.
	h.d.Apply(sandbox.Update{SandboxID: "s1", MCPCall: &sandbox.MCPCall{
		Time:      time.Now(),
		Server:    "sandbox",
		FromAgent: true,
		Method:    "tools/call",
		Summary:   "first\nsecond\x1b[31m\u202eend",
	}})
	h.tt.Frame()
	h.click(mcpCallsLabel)
	if !h.tt.HasText("tools/call first second[31mend") {
		t.Errorf("MCP call summary not sanitized to single line: %q", h.tt.Texts())
	}
	for i := range maxMCPCalls + 5 {
		h.d.Apply(sandbox.Update{SandboxID: "s1", MCPCall: &sandbox.MCPCall{
			Time:    time.Now(),
			Server:  "sandbox",
			Method:  "tools/call",
			Summary: "entry-" + strconv.Itoa(i),
		}})
	}
	if len(v.mcpCalls) != maxMCPCalls {
		t.Fatalf("len(mcpCalls) = %d, want %d", len(v.mcpCalls), maxMCPCalls)
	}
	if cap(v.mcpCalls) > maxMCPCalls {
		// Verify vacated tail slots in the backing array were cleared.
		full := unsafe.Slice(unsafe.SliceData(v.mcpCalls), cap(v.mcpCalls))
		for i := maxMCPCalls; i < len(full); i++ {
			if full[i].Summary != "" || full[i].Server != "" || full[i].Method != "" {
				t.Errorf("dropped backing-array slot %d still pins %+v", i, full[i])
			}
		}
	}
}

// The Card says which Interface is in use and what is expected there,
// and that there is none.
func TestTheInterfaceInUseIsShown(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{
		{Name: "utun4", ExpectedExitAddresses: []string{"203.0.114.7"}},
		{Name: "en0", AnyExitAddress: true},
	}
	h := newHarness(t, []sandbox.Config{cfg})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateOpen, ExitAddress: "203.0.114.7"}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{Open: true, Interface: "utun4", InterfaceChange: 1, ExitAddress: "203.0.114.7"}})
	h.tt.Frame()
	if facts := h.facts("Research"); !strings.Contains(facts, "Interface|utun4") || !strings.Contains(facts, "Expected|203.0.114.7") {
		t.Errorf("with the tunnel in use the Card says %s", facts)
	}
	h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{Open: true, Interface: "en0", InterfaceChange: 2, ExitAddress: "198.51.101.4"}})
	h.tt.Frame()
	if facts := h.facts("Research"); !strings.Contains(facts, "Interface|en0") || !strings.Contains(facts, "Expected|any exit address") {
		t.Errorf("with en0 in use the Card says %s", facts)
	}
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockNoInterface}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{LockReason: sandbox.LockNoInterface, InterfaceChange: 3}})
	h.tt.Frame()
	if facts := h.facts("Research"); !strings.Contains(facts, "State|GATE LOCKED [No Interface]") || !strings.Contains(facts, "Interface|None (no Allowed Interface is up)") {
		t.Errorf("with no Interface in use the Card says %s", facts)
	}
	// The glyph of its state says the same to whoever does not see it.
	if h.count("GATE LOCKED [No Interface]") == 0 {
		t.Errorf("with no Interface in use the window shows %q", h.tt.Texts())
	}
}

// Where the Interface in use expects any exit address but a physical
// one, the Card says which those are, as the gatekeeper took note of
// them, and why the gate is locked while they are not known.
func TestThisMacsPhysicalExitAddressesAreShown(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{{Name: "utun9", AnyExitAddressButPhysical: true}}
	h := newHarness(t, []sandbox.Config{cfg, gated("s2", "Scraper")})
	h.tt.Resize(1280, 900)
	shown := func(status sandbox.Status, gate sandbox.GateTelemetry) string {
		t.Helper()
		gate.Interface, gate.InterfaceChange = "utun9", 1
		h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &status})
		h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &gate})
		h.tt.Frame()
		return strings.Join(h.tt.Texts(), "|") + "|" + h.facts("Research")
	}

	// Not known: the Card says so in the app's own words.
	texts := shown(sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockPhysicalExitUnknown}, sandbox.GateTelemetry{LockReason: sandbox.LockPhysicalExitUnknown})
	for _, want := range []string{"GATE LOCKED [Physical Exit Address Unknown]", "Expected|any non-physical (not known)"} {
		if !strings.Contains(texts, want) {
			t.Errorf("with this Mac's physical exit addresses unknown the window does not say %q: %s", want, texts)
		}
	}
	if !h.d.view("s1").needsUser() {
		t.Error("a locked gate does not mark the sandbox")
	}
	// Known: named, one or several, or said to be none.
	open := sandbox.Status{State: sandbox.StateGateOpen, ExitAddress: "198.51.101.9"}
	for want, physical := range map[string][]string{
		"Expected|any non-physical (203.0.114.9)":                       {"203.0.114.9"},
		"Expected|any non-physical (203.0.114.10, 203.0.114.9)":         {"203.0.114.10", "203.0.114.9"},
		"Expected|any non-physical (no physical exit address detected)": nil,
	} {
		if texts := shown(open, sandbox.GateTelemetry{Open: true, ExitAddress: "198.51.101.9", PhysicalExitAddresses: physical, PhysicalExitKnown: true}); !strings.Contains(texts, want) {
			t.Errorf("with the physical exit addresses %v the Card does not say %q: %s", physical, want, texts)
		}
	}
	// At the window's smallest, with as much to say as there is, the
	// header keeps its controls, and the Card says every fact inside the
	// window.
	const width, height = 900, 600
	h.tt.Resize(width, height)
	h.d.view("s1").running = cfg
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{Clock: "2026-11-18T01:33:01Z"}})
	for _, what := range []string{"locked", "open"} {
		texts := shown(sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockPhysicalExitUnknown}, sandbox.GateTelemetry{LockReason: sandbox.LockPhysicalExitUnknown})
		expected := "any non-physical (not known)"
		if what == "open" {
			texts = shown(sandbox.Status{State: sandbox.StateGateOpen, ExitAddress: "198.51.101.199"}, sandbox.GateTelemetry{Open: true, ExitAddress: "198.51.101.199",
				ProbeLatency: 1234 * time.Millisecond, PacketsPassed: 123456, PacketsRejected: 1234, PhysicalExitAddresses: []string{"203.0.114.119", "203.0.114.120"}, PhysicalExitKnown: true})
			expected = "any non-physical (203.0.114.119, 203.0.114.120)"
		}
		if !strings.Contains(texts, "Expected|"+expected) {
			t.Fatalf("%s: the Card does not say %q: %s", what, expected, texts)
		}
		h.rest("Research")
		for _, fact := range []string{"Setup", "Stop", "Clone", "Destroy", "State", "Interface", "utun9", "Exit address", "Expected", expected, "Probe latency", "Packets", "Sandbox clock", "2026-11-18T01:33:01Z"} {
			box, ok := h.tt.Find(fact)
			if !ok {
				t.Fatalf("%s: at %dx%d the window does not show %q: %q", what, width, height, fact, h.tt.Texts())
			}
			if box.X < 0 || box.Y < 0 || box.X+box.W > width || box.Y+box.H > height || box.W <= 0 || box.H <= 0 {
				t.Errorf("%s: at %dx%d %q is at %+v, not inside the window", what, width, height, fact, box)
			}
		}
		h.park()
	}
	h.tt.Resize(1280, 900)

	// A mismatch names the address, which is this Mac's
	// physical exit address.
	texts = shown(sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockExitAddressMismatch, ExitAddress: "203.0.114.9"},
		sandbox.GateTelemetry{LockReason: sandbox.LockExitAddressMismatch, ExitAddress: "203.0.114.9", PhysicalExitAddresses: []string{"203.0.114.9"}, PhysicalExitKnown: true})
	for _, want := range []string{"GATE LOCKED [Exit Address Mismatch]", "Exit address|203.0.114.9", "Expected|any non-physical (203.0.114.9)"} {
		if !strings.Contains(texts, want) {
			t.Errorf("locked on this Mac's physical exit address the window does not say %q: %s", want, texts)
		}
	}
}

// A way out may expect this Mac's physical exit address, and no other: the
// form offers it, keeps it, and the Card says what is expected there, with
// this Mac's physical exit address as the gatekeeper has taken note of
// them.
func TestThisMacsPhysicalExitAddressIsExpected(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{{Name: "en0", PhysicalExitAddress: true}}
	rows := newDraft(cfg)
	if got := rows.interfaces.Peek()[0].expect.Peek(); got != expectPhysical {
		t.Fatalf("a way out that expects this Mac's physical exit address shows %q", got)
	}
	back, errs := rows.config(cfg)
	if got := back.AllowedInterfaces; len(errs) != 0 || len(got) != 1 || !got[0].PhysicalExitAddress || got[0].Expectations() != 1 || len(back.Validate()) != 0 {
		t.Fatalf("the form gives back %+v (%v)", got, errs)
	}
	if expectations[len(expectations)-1] != expectPhysical || len(expectations) != 4 {
		t.Errorf("the form offers %q", expectations)
	}

	// Chosen in the form, it is what is saved.
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.choose("Expected exit address for Interface 1", expectations, expectPhysical)
	if h.tt.HasText("203.0.114.7") {
		t.Error("the addresses typed before are shown beside an expectation that takes none")
	}
	h.click("Save")
	h.settle("the save", func() bool { return len(h.backend.lastSaved()) == 1 })
	if got := h.backend.lastSaved()[0].AllowedInterfaces; len(got) != 1 || got[0].Name != "en0" || !got[0].PhysicalExitAddress || got[0].Expectations() != 1 {
		t.Fatalf("saved %+v", got)
	}
	if help := h.told("About Interfaces"); !strings.Contains(help, "or physical only") {
		t.Errorf("what is said about the rows: %s", help)
	}

	// What the Card says is expected.
	physical := sandbox.AllowedInterface{Name: "en0", PhysicalExitAddress: true}
	for want, gate := range map[string]sandbox.GateTelemetry{
		"physical (not known)":                {},
		"physical (none detected)":            {PhysicalExitKnown: true},
		"physical (203.0.114.7)":              {PhysicalExitKnown: true, PhysicalExitAddresses: []string{"203.0.114.7"}},
		"physical (203.0.114.7, 203.0.114.8)": {PhysicalExitKnown: true, PhysicalExitAddresses: []string{"203.0.114.7", "203.0.114.8"}},
	} {
		if got := expectedAt(physical, gate); got != want {
			t.Errorf("with %+v the Card says %q is expected, want %q", gate, got, want)
		}
	}
}

// At the window's smallest a row of the Allowed Interfaces is inside the
// form: its way out, Up and Remove on one line, and under them what is
// expected there, with the addresses beside it where addresses are, and
// nothing cut off.
func TestARowOfTheAllowedInterfacesFitsTheSmallestWindow(t *testing.T) {
	const width, height = 900, 600
	cfg := gated("s1", "Research")
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{
		{Name: "utun9", AnyExitAddressButPhysical: true},
		{Name: "en0", ExpectedExitAddresses: []string{"203.0.114.7", "198.51.101.9", "198.51.101.10"}},
	}
	for _, size := range [][2]int{{width, height}, {1280, 860}} {
		h := newHarness(t, []sandbox.Config{cfg})
		h.tt.Resize(float32(size[0]), float32(size[1]))
		inside := func(what string) ui.Rect {
			t.Helper()
			box, ok := h.tt.Find(what)
			if !ok {
				t.Fatalf("at %dx%d the form does not show %q: %q", size[0], size[1], what, h.tt.Texts())
			}
			if box.X < h.d.sidebarWidth.Peek() || box.X+box.W > float32(size[0]) || box.W <= 0 || box.H <= 0 {
				t.Errorf("at %dx%d %q is at %+v, not inside the form", size[0], size[1], what, box)
			}
			return box
		}
		// An Interface that is not up now is still the row's, and says so.
		if h.count("utun9 (offline)") != 1 || h.count(ifaceWiFi) != 1 {
			t.Errorf("at %dx%d the rows name their Interfaces as %q", size[0], size[1], h.tt.Texts())
		}
		for _, n := range []string{"1", "2"} {
			ifc, up, remove, expect := inside("Interface "+n), inside("Move Interface "+n+" up"), inside("Remove Interface "+n), inside("Expected exit address for Interface "+n)
			// One line, in this order, none over another, with room to
			// read the longest of this Mac's names.
			if !(ifc.X+ifc.W <= up.X && up.X+up.W <= remove.X) || ifc.W < 330 {
				t.Errorf("at %dx%d row %s: the Interface is at %+v, Up at %+v and Remove at %+v", size[0], size[1], n, ifc, up, remove)
			}
			// Under it, from where the line begins.
			if expect.Y < ifc.Y+ifc.H || expect.X != ifc.X || expect.W < 190 {
				t.Errorf("at %dx%d row %s: what is expected is at %+v, want it under the line that begins at %v", size[0], size[1], n, expect, ifc.X)
			}
			if n == "1" {
				// With no address to ask for, it has the line.
				if _, asked := h.tt.Find("Expected exit addresses for Interface " + n); asked || expect.X+expect.W != remove.X+remove.W {
					t.Errorf("at %dx%d row %s: what is expected is at %+v, want it to end with the line at %v", size[0], size[1], n, expect, remove.X+remove.W)
				}
				continue
			}
			// The addresses beside it, to the line's end, with room for
			// two of them.
			exits := inside("Expected exit addresses for Interface " + n)
			if exits.Y != expect.Y || exits.X < expect.X+expect.W || exits.X+exits.W != remove.X+remove.W || exits.W < 240 {
				t.Errorf("at %dx%d row %s: the addresses are at %+v, want them beside %+v, to the line's end at %v", size[0], size[1], n, exits, expect, remove.X+remove.W)
			}
		}
	}
}

// A sandbox's Setup is its name, its network, its Shared Folder and the
// rest. Check starts the sandbox with its Setup still shown, and its
// gate says there whether the network is as required. The Header's
// Setup then gives the Panes, and the Setup again, without starting
// anything.
func TestCheckStartsTheSandboxWithItsSetupShown(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	v := h.d.view("s1")
	if got := h.order(sectionNetwork, sharedFolderField, "Clock Policy", "Resources"); got != sectionNetwork+" "+sharedFolderField+" Clock Policy Resources" {
		t.Errorf("the Setup's parts stand in the order %q", got)
	}
	if !h.tt.HasText("Not checked yet. Click Check to start the sandbox and verify the gate.") {
		t.Errorf("before the network was checked the Setup says %q", h.tt.Texts())
	}

	// Check saves the Setup and starts the sandbox: its page is still
	// its Setup.
	h.click("Check")
	h.settle("the backend to be asked to start", func() bool {
		h.backend.mu.Lock()
		defer h.backend.mu.Unlock()
		return len(h.backend.started) == 1 && h.backend.started[0].ID == "s1"
	})
	if h.backend.saveCount() != 1 || !v.showSetup || !h.tt.HasText(sectionNetwork) || !h.tt.HasText("Starting…") || h.tt.HasText("Pane 1") {
		t.Fatalf("after Check: %d saves, and the window shows %q", h.backend.saveCount(), h.tt.Texts())
	}
	// A locked gate is said there. The sandbox runs: its first Pane has
	// its shell, behind the Setup.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockProbeUnanswered}})
	h.settle("the first Pane's shell", func() bool { return len(v.panes) == 1 && v.panes[0].session != nil })
	if !h.tt.HasText("GATE LOCKED [Probe Unanswered]") || h.tt.HasText("Terminal") || !h.tt.HasText("Sandbox is running. Changes apply on restart (or via Check), which closes open Panes.") {
		t.Errorf("with its gate locked the Setup says %q", h.tt.Texts())
	}
	h.click("Save")
	h.settle("the running sandbox config to be saved", func() bool {
		return h.tt.HasText("Saved. Restart or click Check to apply.")
	})
	// The gate opens: the line holds, and says what the gate does.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{Open: true, Interface: "en0", ExitAddress: "203.0.114.7"}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &open})
	h.tt.Frame()
	if !h.tt.HasText("GATE OPEN [203.0.114.7] · Interface en0") {
		t.Fatalf("with its gate open the Setup says %q", h.tt.Texts())
	}
	if _, holds := h.tt.Find("Gate open"); !holds {
		t.Errorf("the open gate is not ticked: %q", h.tt.Texts())
	}

	// The Header's Setup gives the Panes. Nothing that is started
	// changed: the sandbox is not stopped and not started again, and
	// the shell is the one its start opened.
	h.click("Setup")
	if !h.tt.HasText("Pane 1") || !h.tt.HasText("Terminal") || h.tt.HasText(sectionNetwork) {
		t.Fatalf("the page of a running sandbox shows %q", h.tt.Texts())
	}
	if len(h.backend.started) != 1 || len(h.backend.stopped) != 0 || len(h.backend.opened()) != 1 {
		t.Errorf("showing the Panes started the sandbox %d times, stopped it %d times and opened %d sessions", len(h.backend.started), len(h.backend.stopped), len(h.backend.opened()))
	}
	// And the Setup is there to look at, behind its control.
	h.click("Setup")
	if !h.tt.HasText(sectionNetwork) || h.tt.HasText("Terminal") {
		t.Errorf("the Setup of a running sandbox shows %q", h.tt.Texts())
	}
	h.click("Setup")

	// A sandbox that stops by itself shows its Setup, and says why.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateError, Error: "the gatekeeper stopped"}})
	h.tt.Frame()
	if !h.tt.HasText(sectionNetwork) || !h.tt.HasText("the gatekeeper stopped") || h.tt.HasText("Pane 1") {
		t.Errorf("after the sandbox stopped by itself the window shows %q", h.tt.Texts())
	}
	// Start, from there, shows its Panes.
	h.click("Start")
	h.settle("the second start", func() bool { return len(h.backend.started) == 2 && !v.busy })
	h.runs("s1")
	if !h.tt.HasText("Terminal") || h.tt.HasText(sectionNetwork) {
		t.Errorf("after Start the window shows %q", h.tt.Texts())
	}
}

// Nothing of a running workstation is changed: what it mounts, what its
// gate expects. Check stops a sandbox that runs otherwise than its Setup
// now has it, and starts it again; one that runs as its Setup has it
// goes on, with its Panes.
func TestCheckStartsAgainWhatTheSetupChanged(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	// A stop is told as the orchestrator tells it: while the sandbox is
	// being stopped, before what stopped it goes on.
	h.backend.tell = func(u sandbox.Update) { h.queue <- func() { h.d.Apply(u) } }
	v := h.d.view("s1")
	starts := func() int {
		h.backend.mu.Lock()
		defer h.backend.mu.Unlock()
		return len(h.backend.started)
	}
	h.click("Check")
	h.settle("the start", func() bool { return starts() == 1 && !v.busy })
	h.click("Check")
	if v.busy {
		t.Fatal("Check started the sandbox again while waiting for its gate")
	}
	h.runs("s1")
	first := h.connOf("s1", 0)

	// Check again, with nothing changed: it goes on running, and its
	// Pane's shell with it.
	h.click("Check")
	h.tt.Frame()
	if _, closed := first.state(); starts() != 1 || len(h.backend.stopped) != 0 || closed {
		t.Fatalf("Check with nothing changed started the sandbox %d times and stopped it %d times; its shell closed: %v", starts(), len(h.backend.stopped), closed)
	}
	h.replace("Name", "Renamed")
	h.click("Check")
	if _, closed := first.state(); v.busy || closed {
		t.Fatal("renaming the sandbox restarted its workstation")
	}
	// Another resolver: Check starts it again, its Setup still shown,
	// and what was in its Pane ended with the workstation.
	h.replace("Resolver", "9.9.9.9")
	h.click("Check")
	h.settle("the second start", func() bool { return starts() == 2 && !v.busy })
	if got := strings.Join(h.backend.done(0), ", "); !strings.HasSuffix(got, "save, stop s1") || !v.showSetup || h.backend.started[1].Gate.Resolver != "9.9.9.9" {
		t.Fatalf("after Check with another resolver the backend was asked to %s", got)
	}
	if _, closed := first.state(); !closed {
		t.Error("the shell of the workstation that was stopped is still open")
	}
	h.runs("s1")
	if second := h.connOf("s1", 0); second == first || len(h.backend.opened()) != 2 {
		t.Fatalf("started again, the sandbox shows the session %q, of %d opened", second.id, len(h.backend.opened()))
	}
	if !h.tt.HasText(sectionNetwork) || h.tt.HasText("Terminal") {
		t.Errorf("what the stop said took the Setup out of the page: %q", h.tt.Texts())
	}

	// Given a Shared Folder: Check stops the sandbox and starts it with
	// the folder.
	h.giveFolder("research")
	h.click("Check")
	h.settle("the third start", func() bool { return starts() == 3 && !v.busy })
	if got := h.backend.started[2]; got.SharedFolder != "research" || len(h.backend.stopped) != 2 {
		t.Fatalf("after Check with a Shared Folder: started with %q, stopped %d times", got.SharedFolder, len(h.backend.stopped))
	}
}

// terminalAt clicks in the terminal of a Pane of the sandbox shown,
// which gives it the keyboard.
func (h *harness) terminalAt(pane int) {
	h.t.Helper()
	cfg := h.d.config(h.d.selected.Peek())
	at, ok := h.tt.Find(paneName(pane) + " of " + cfg.Name)
	if !ok {
		h.t.Fatalf("no %s in the window: %q", paneName(pane), h.tt.Texts())
	}
	h.tt.ClickAt(ui.Point{X: at.X+at.W/2, Y: at.Y+at.H/2+stripHeight/2})
	h.tt.Frame()
}

// A running sandbox's page is Panes of login shells: one at its start,
// and others added from a Pane's own strip, where Add Pane Beside and
// Add Pane Below give half that Pane's room to a new one: four side by
// side and four one over another at most, and a control that can add
// none is dimmed and says why. A Pane's strip closes it, and its shell
// with it, and the Pane it shared its room with takes all of it; a
// shell that ends by itself leaves its Pane, which says so and offers
// another.
func TestPanes(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.tt.Resize(1280, 900)
	h.runs("s1")
	v := h.d.view("s1")
	box := func(pane int) ui.Rect {
		t.Helper()
		at, ok := h.tt.Find(paneName(pane) + " of Research")
		if !ok {
			t.Fatalf("no %s in the window: %q", paneName(pane), h.tt.Texts())
		}
		return at
	}
	typed := func(pane int, text string) {
		t.Helper()
		conn := h.connOf("s1", pane)
		before, _ := conn.state()
		h.tt.Type(text)
		h.settle("what was typed to reach "+paneName(pane), func() bool { now, _ := conn.state(); return now == before+text })
	}
	// add clicks a control that adds a Pane, and returns the shell of the
	// Pane that came, which stands at a place among the others.
	add := func(label string, at int) *fakeConn {
		t.Helper()
		panes, opened := len(v.panes), len(h.backend.opened())
		h.click(label)
		h.settle("another Pane's shell", func() bool {
			return len(v.panes) == panes+1 && v.panes[at].session != nil && len(h.backend.opened()) == opened+1
		})
		conn := h.connOf("s1", at)
		if conn != h.backend.opened()[opened] || conn.sandbox != "s1" {
			t.Fatalf("%s did not show the one shell it opened as %s", label, paneName(at))
		}
		return conn
	}
	near := func(a, b float32) bool { return math.Abs(float64(a-b)) <= 1 }
	// has is whether the window shows this text, or something labelled
	// so, and nothing longer.
	has := func(text string) bool { _, ok := h.tt.Find(text); return ok }

	// One Pane fills the page, and is not to be closed: a running
	// sandbox has one.
	first := h.connOf("s1", 0)
	if one := box(0); one.X > h.d.sidebarWidth.Peek()+8 || one.X+one.W < 1279 || one.Y+one.H < 899 || has("Close Pane 1") {
		t.Fatalf("the first Pane is at %+v: %q", one, h.tt.Texts())
	}
	typed(0, "one")
	// The Header has no control that adds a Pane: each Pane's strip has.
	for _, label := range []string{beside(0), below(0)} {
		if at, ok := h.tt.Find(label); !ok || at.Y < HeaderHeight || at.Y+at.H > HeaderHeight+stripHeight+2 {
			t.Fatalf("%s is at %+v, not in the strip of Pane 1: %q", label, at, h.tt.Texts())
		}
	}

	// Add Pane Beside halves it: the new Pane stands right of it, as
	// high, and has the keyboard as it comes.
	second := add(beside(0), 1)
	one, two := box(0), box(1)
	if two.X < one.X+one.W || two.Y != one.Y || two.H != one.H || !near(one.W, two.W) || two.X+two.W < 1279 || !has("Close Pane 1") || !has("Close Pane 2") {
		t.Fatalf("with two Panes, the first is at %+v and the second at %+v: %q", one, two, h.tt.Texts())
	}
	typed(1, "two")
	// A click in a Pane's terminal gives it the keyboard.
	h.terminalAt(0)
	typed(0, "-again")

	// Add Pane Below halves the first again: the new Pane stands under
	// it, as wide, and is Pane 2 by where it stands; the Pane beside
	// them, Pane 3 now, is as it was.
	third := add(below(0), 1)
	one, under, right := box(0), box(1), box(2)
	if under.Y < one.Y+one.H || under.X != one.X || under.W != one.W || !near(one.H, under.H) || under.Y+under.H < 899 || right != two {
		t.Fatalf("with Pane 1 divided below, the Panes are at %+v, %+v and %+v; the Pane beside was at %+v", one, under, right, two)
	}
	if h.connOf("s1", 0) != first || h.connOf("s1", 2) != second {
		t.Fatalf("after Add Pane Below the Panes show other sessions than they did")
	}
	typed(1, "three")
	// And the Pane beside them is halved by itself.
	fourth := add(beside(2), 3)
	if three, four := box(2), box(3); four.X < three.X+three.W || four.Y != three.Y || four.H != right.H || !near(three.W, four.W) || three.X != right.X || box(0) != one || box(1) != under {
		t.Fatalf("with Pane 3 divided beside, the Panes are at %+v, %+v, %+v and %+v", box(0), box(1), three, four)
	}
	typed(3, "four")

	// Each divider is dragged by itself: the one between Pane 1 and
	// Pane 2 moves them and nothing else, and a double click puts it
	// back in the middle.
	three, four := box(2), box(3)
	lineX, lineY := one.X+one.W/2, one.Y+one.H
	h.dragDivider(lineX, lineY, lineX, lineY+120, func() {})
	if lower := box(0); !near(lower.H, one.H+120) || !near(box(1).H, under.H-120) || box(2) != three || box(3) != four {
		t.Fatalf("after the divider under Pane 1 was dragged down by 120 the Panes are at %+v, %+v, %+v and %+v", lower, box(1), box(2), box(3))
	}
	h.doubleClickAt(lineX, lineY+120)
	h.tt.Frame()
	h.tt.Frame()
	if box(0) != one || box(1) != under {
		t.Errorf("after a double click on their divider Pane 1 and Pane 2 are at %+v and %+v, want %+v and %+v", box(0), box(1), one, under)
	}

	// A Pane's strip closes it: its shell is hung up, the Pane it shared
	// its room with takes all of it, the Panes after it are named anew,
	// and the others keep their sessions.
	h.click("Close Pane 2")
	h.settle("the Pane to close", func() bool { _, closed := third.state(); return closed && len(v.panes) == 3 })
	if h.connOf("s1", 0) != first || h.connOf("s1", 1) != second || h.connOf("s1", 2) != fourth || len(v.sessions) != 3 {
		t.Fatalf("after Pane 2 closed the Panes show other sessions than the three that were left: %q", h.tt.Texts())
	}
	if whole := box(0); whole.X != one.X || whole.W != one.W || whole.Y != one.Y || whole.Y+whole.H < 899 || box(1) != three || box(2) != four {
		t.Fatalf("after the Pane under it closed, Pane 1 is at %+v and the others at %+v and %+v", whole, box(1), box(2))
	}
	for i, conn := range []*fakeConn{first, second, fourth} {
		if _, closed := conn.state(); closed {
			t.Errorf("closing Pane 2 closed the session of what is now Pane %d", i+1)
		}
	}
	// Closing a Pane is no session that ended by itself.
	if why := h.needs("s1"); why != "" {
		t.Errorf("after a Pane was closed its sandbox needs its user for %q", why)
	}

	// A shell that ends by itself leaves its Pane, which says so and
	// offers another: none is started unasked.
	second.shell.Close()
	h.settle("the Pane to say that its shell ended", func() bool { return v.panes[1].session == nil && h.tt.HasText(paneEnded) })
	if len(v.panes) != 3 || len(v.sessions) != 2 || !has("New Session in Pane 2") || has("New Session in Pane 1") {
		t.Fatalf("after a shell ended the window shows %q", h.tt.Texts())
	}
	opened := len(h.backend.opened())
	for range 5 {
		h.settle("a frame", func() bool { return true })
	}
	if len(h.backend.opened()) != opened {
		t.Fatal("a shell was started unasked in the Pane whose shell ended")
	}
	h.click("New Session in Pane 2")
	h.settle("the Pane's new shell", func() bool { return v.panes[1].session != nil && len(h.backend.opened()) == opened+1 })
	if h.tt.HasText(paneEnded) || has("New Session in Pane 2") {
		t.Errorf("with its new shell the Pane still says %q", h.tt.Texts())
	}
	typed(1, "anew")

	// A shell that cannot be started says why in its Pane, and is asked
	// for again there.
	h.backend.mu.Lock()
	h.backend.openErr = errors.New("the sandbox is not running")
	h.backend.mu.Unlock()
	h.click(beside(2))
	h.settle("the Pane to say why it has no shell", func() bool { return len(v.panes) == 4 && h.tt.HasText("the sandbox is not running") })
	h.backend.mu.Lock()
	h.backend.openErr = nil
	h.backend.mu.Unlock()
	h.click("New Session in Pane 4")
	h.settle("the Pane's shell", func() bool { return v.panes[3].session != nil && !h.tt.HasText("the sandbox is not running") })

	// Four Panes stand side by side now, and no fifth: Add Pane Beside is
	// dimmed on each, says why to whoever rests the pointer on it, and
	// does nothing. Add Pane Below still adds.
	for i := range 4 {
		if why := v.cannotDivide(v.panes[i], false); why != fullAcross {
			t.Fatalf("with four Panes side by side, %s says %q", beside(i), why)
		}
		at, ok := h.tt.Find(beside(i))
		if !ok {
			t.Fatalf("with four Panes side by side there is no %s: %q", beside(i), h.tt.Texts())
		}
		h.tt.ClickAt(ui.Point{X: at.X+at.W/2, Y: at.Y+at.H/2})
		h.settle("a frame", func() bool { return true })
	}
	if len(v.panes) != 4 || len(h.backend.opened()) != opened+2 {
		t.Fatalf("a dimmed Add Pane Beside made a Pane: there are %d, of %d shells", len(v.panes), len(h.backend.opened()))
	}
	if told := strings.Split(h.told(beside(1)), "|"); !slices.Contains(told, fullAcross) || slices.Contains(told, addPaneBesideLabel) {
		t.Errorf("a dimmed Add Pane Beside says %q", told)
	}
	if told := strings.Split(h.told(below(1)), "|"); !slices.Contains(told, addPaneBelowLabel) || slices.Contains(told, fullDown) {
		t.Errorf("Add Pane Below, which can add a Pane, says %q", told)
	}
	h.park()

	// Sixteen at most, four by four: then every control that adds a Pane
	// is dimmed, and a click on any adds none.
	h.fill()
	if across, down := v.root.extent(nil, false); len(v.panes) != 16 || across != 4 || down != 4 {
		t.Fatalf("filled, the page has %d Panes, %d side by side and %d one over another", len(v.panes), across, down)
	}
	shells := len(h.backend.opened())
	for i := range 16 {
		for _, label := range []string{beside(i), below(i)} {
			at, ok := h.tt.Find(label)
			if !ok {
				t.Fatalf("with sixteen Panes there is no %s", label)
			}
			h.tt.ClickAt(ui.Point{X: at.X+at.W/2, Y: at.Y+at.H/2})
			h.settle("a frame", func() bool { return true })
		}
	}
	if len(v.panes) != 16 || len(h.backend.opened()) != shells || v.roomForPane() {
		t.Fatalf("with sixteen Panes a click made another: there are %d, of %d shells", len(v.panes), len(h.backend.opened()))
	}
	if told := h.told(below(5)); !strings.Contains(told, fullDown) {
		t.Errorf("with four Panes one over another, Add Pane Below says %s", told)
	}
	h.park()

	// Down to one Pane, which stays.
	for len(v.panes) > 1 {
		n := len(v.panes)
		h.click("Close Pane " + strconv.Itoa(n))
		h.settle("the Pane to close", func() bool { return len(v.panes) == n-1 })
	}
	if has("Close Pane 1") || len(v.sessions) != 1 {
		t.Errorf("with one Pane left the window shows %q, and the sandbox holds %d sessions", h.tt.Texts(), len(v.sessions))
	}
	if only := box(0); only.X > h.d.sidebarWidth.Peek()+8 || only.X+only.W < 1279 || only.Y+only.H < 899 {
		t.Errorf("the one Pane left is at %+v, not all of the page", only)
	}

	// A sandbox that stops takes its Panes with it, and starts with one
	// again.
	last := h.connOf("s1", 0)
	h.click(beside(0))
	h.settle("a second Pane", func() bool { return len(v.panes) == 2 && v.panes[1].session != nil })
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	h.settle("the sessions to close", func() bool { _, closed := last.state(); return closed && len(v.panes) == 0 })
	for _, conn := range h.backend.opened() {
		if _, closed := conn.state(); !closed {
			t.Errorf("the session %s outlived its sandbox", conn.id)
		}
	}
	h.runs("s1")
	if len(v.panes) != 1 {
		t.Errorf("started again, the sandbox has %d Panes", len(v.panes))
	}
}

// A shell that was being started when its sandbox stopped, or when its
// Pane was closed, is hung up when it comes, and shown nowhere.
func TestAShellThatComesTooLateIsHungUp(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	v := h.d.view("s1")
	// The sandbox runs, and stops before what the backend opened is
	// taken.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &open})
	waitFor := func(n int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for len(h.backend.opened()) < n {
			if time.Now().After(deadline) {
				t.Fatalf("the backend opened %d sessions, want %d", len(h.backend.opened()), n)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFor(1)
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	h.settle("the late shell to be hung up", func() bool { _, closed := h.backend.opened()[0].state(); return closed })
	if len(v.sessions) != 0 || len(v.panes) != 0 {
		t.Fatalf("a stopped sandbox holds %d sessions in %d Panes", len(v.sessions), len(v.panes))
	}

	// A Pane that is closed while its shell is being started.
	h.runs("s1")
	h.click(h.besideLast())
	if len(v.panes) != 2 || !v.panes[1].opening {
		t.Fatalf("after Add Pane the sandbox has %d Panes", len(v.panes))
	}
	waitFor(3)
	h.click("Close Pane 2")
	h.settle("the late shell to be hung up", func() bool { _, closed := h.backend.opened()[2].state(); return closed })
	if len(v.sessions) != 1 || len(v.panes) != 1 {
		t.Errorf("after its Pane was closed the sandbox holds %d sessions in %d Panes", len(v.sessions), len(v.panes))
	}
}

// agentIn has the workstation of a sandbox say which agent runs in the
// session of each of its Panes, as the supervisor reports it: one name
// for each Pane, empty for a plain shell. The sessions that are Hidden
// are said to run what they ran.
func (h *harness) agentIn(id string, agents ...string) {
	h.t.Helper()
	v := h.d.view(id)
	// What the workstation said of its daemons and its memory stands.
	status := v.workstation
	status.Clock, status.Sessions = "2026-11-20T09:00:00Z", nil
	for _, s := range v.sessions {
		agent := s.agent
		for i, p := range v.panes {
			if p.session == s && i < len(agents) {
				agent = agents[i]
			}
		}
		if s.over {
			continue
		}
		status.Sessions = append(status.Sessions, sandbox.SessionState{ID: s.id, Agent: agent})
	}
	h.d.Apply(sandbox.Update{SandboxID: id, Workstation: &status})
	h.settle("a frame", func() bool { return true })
}

// drag drags what is labelled from onto what is labelled to, as a
// pointer does.
func (h *harness) drag(from, to string) {
	h.t.Helper()
	a, ok := h.tt.Find(from)
	b, ok2 := h.tt.Find(to)
	if !ok || !ok2 {
		h.t.Fatalf("dragging %q onto %q: the window shows %q", from, to, h.tt.Texts())
	}
	fromX, fromY, toX, toY := a.X+a.W/2, a.Y+a.H/2, b.X+b.W/2, b.Y+b.H/2
	h.tt.Press(ui.Point{X: fromX, Y: fromY}, 0)
	for _, f := range []float32{0.2, 0.5, 0.8, 1} {
		h.tt.MoveTo(ui.Point{X: fromX+(toX-fromX)*f, Y: fromY+(toY-fromY)*f})
		h.tt.Frame()
	}
	h.tt.Release(ui.Point{X: toX, Y: toY})
	h.settle("the drop", func() bool { return true })
}

// A session in which an agent runs is an Agent Session: its agent's
// glyph stands in the Header, and its Pane's strip names the agent. The
// app learns which agent it is from the workstation, which reads the
// names of the session's processes, and from nothing the session
// printed. It can be Hidden: its Pane gets a login shell, and the
// session goes on behind its glyph, which shows it again.
func TestAgentSessionsHaveGlyphsInTheHeader(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.tt.Resize(1280, 900)
	h.runs("s1")
	v := h.d.view("s1")
	glyph := func(label string) ui.Rect {
		t.Helper()
		at, ok := h.tt.Find(label)
		if !ok || at.Y < 0 || at.Y+at.H > HeaderHeight {
			t.Fatalf("the glyph %q is at %+v, not in the Header: %q", label, at, h.tt.Texts())
		}
		return at
	}
	typed := func(conn *fakeConn, text string) {
		t.Helper()
		before, _ := conn.state()
		h.tt.Type(text)
		h.settle("what was typed to reach the session "+conn.id, func() bool { now, _ := conn.state(); return now == before+text })
	}
	open := func(conn *fakeConn) bool { _, closed := conn.state(); return !closed }

	// A plain shell has no glyph, and nothing to hide.
	if h.tt.HasText("Claude Code") || h.tt.HasText(hideLabel) || len(v.agentSessions()) != 0 {
		t.Fatalf("with a plain shell the window shows %q", h.tt.Texts())
	}
	// What the workstation says of a session the app does not hold, or
	// of none, changes nothing.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{Sessions: []sandbox.SessionState{{ID: "not-mine", Agent: "codex"}}}})
	h.tt.Frame()
	if len(v.agentSessions()) != 0 {
		t.Fatal("a session the app did not open was taken for one of the sandbox's")
	}

	// Its user starts Claude Code in the Pane: the workstation says so,
	// and the session has its glyph, its Pane the agent's name and Hide.
	agent := h.connOf("s1", 0)
	h.agentIn("s1", "claude")
	at := glyph("Claude Code, in Pane 1")
	if at.W != sessionGlyph || at.H != sessionGlyph || h.count("Claude Code") != 1 || !h.tt.HasText("Hide the session of Pane 1") {
		t.Fatalf("with an agent in Pane 1 its glyph is at %+v and the window shows %q", at, h.tt.Texts())
	}
	if facts := h.facts("Research"); !strings.Contains(facts, "|Agents|Claude Code|") {
		t.Errorf("the Card says %s", facts)
	}
	if told := h.told("Claude Code, in Pane 1"); !strings.Contains(told, "Claude Code · in Pane 1 — click to focus, or drag onto another Pane to swap") {
		t.Errorf("the glyph says %s", told)
	}
	h.park()

	// Hide: the session goes on, behind its glyph, and its Pane gets a
	// login shell of its own, which has the keyboard.
	h.click("Hide the session of Pane 1")
	h.settle("the Pane's own shell", func() bool { return v.panes[0].session != nil && v.panes[0].session.id != agent.id })
	shell := h.connOf("s1", 0)
	if !open(agent) || len(v.sessions) != 2 || h.tt.HasText(hideLabel+" the session") {
		t.Fatalf("after Hide the agent's session is open: %v, of %d sessions: %q", open(agent), len(v.sessions), h.tt.Texts())
	}
	glyph("Claude Code, Hidden")
	if told := h.told("Claude Code, Hidden"); !strings.Contains(told, "Hidden — click to open in a new Pane, or drag onto a Pane") {
		t.Errorf("the hidden glyph says %s", told)
	}
	h.park()
	typed(shell, "ls")

	// A click on the glyph of a Hidden session shows it in a new Pane,
	// with the keyboard: no shell is started for it.
	h.click("Claude Code, Hidden")
	h.settle("the session's Pane", func() bool {
		return len(v.panes) == 2 && v.panes[1].session != nil && v.panes[1].session.id == agent.id
	})
	if len(h.backend.opened()) != 2 {
		t.Fatalf("showing a Hidden session opened %d sessions in all", len(h.backend.opened()))
	}
	glyph("Claude Code, in Pane 2")
	typed(agent, "hello")

	// Dragged onto another Pane, a session that is shown changes places
	// with what that Pane shows: nothing ends.
	h.drag("Claude Code, in Pane 2", "Pane 1 of Research")
	if v.panes[0].session == nil || v.panes[0].session.id != agent.id || v.panes[1].session == nil || v.panes[1].session.id != shell.id || !open(agent) || !open(shell) {
		t.Fatalf("after the glyph was dropped on Pane 1 the Panes show other sessions than the two, changed over: %q", h.tt.Texts())
	}
	glyph("Claude Code, in Pane 1")
	typed(agent, " again")

	// Closing the Pane of an Agent Session hides the session; closing
	// that of a plain shell ends it.
	h.click("Close Pane 1")
	h.settle("the Pane to close", func() bool { return len(v.panes) == 1 })
	if !open(agent) || !open(shell) || len(v.sessions) != 2 {
		t.Fatalf("closing an Agent Session's Pane: the agent's session is open: %v", open(agent))
	}
	glyph("Claude Code, Hidden")

	// Dropped on a Pane, a Hidden session takes it: the plain shell that
	// was there ends, since nothing stands for it in the Header.
	h.drag("Claude Code, Hidden", "Pane 1 of Research")
	h.settle("the shell to end", func() bool { return !open(shell) && len(v.sessions) == 1 })
	if v.panes[0].session.id != agent.id || !open(agent) {
		t.Fatalf("a Hidden session dropped on a Pane: %q", h.tt.Texts())
	}

	// A second agent, in a second Pane. Dropped on its Pane, the first,
	// Hidden again, takes it, and the second is Hidden in its turn.
	h.click(h.besideLast())
	h.settle("a second Pane's shell", func() bool { return len(v.panes) == 2 && v.panes[1].session != nil })
	other := h.connOf("s1", 1)
	h.agentIn("s1", "claude", "codex")
	glyph("Codex, in Pane 2")
	// The glyphs stand in the order their sessions were opened.
	if first, second := glyph("Claude Code, in Pane 1"), glyph("Codex, in Pane 2"); first.X >= second.X {
		t.Errorf("the glyphs are at %+v and %+v, want the order their sessions were opened in", first, second)
	}
	h.click("Hide the session of Pane 1")
	h.settle("the Pane's own shell", func() bool { return v.panes[0].session != nil && v.panes[0].session.id != agent.id })
	h.drag("Claude Code, Hidden", "Pane 2 of Research")
	if v.panes[1].session.id != agent.id || v.paneOf(v.sessions[slices.IndexFunc(v.sessions, func(s *session) bool { return s.id == other.id })]) != nil || !open(other) || !open(agent) {
		t.Fatalf("a Hidden session dropped on another Agent Session's Pane: %q", h.tt.Texts())
	}
	glyph("Codex, Hidden")
	glyph("Claude Code, in Pane 2")

	// An agent that quits in sight leaves a plain shell: its glyph goes,
	// and its session stays in its Pane.
	h.agentIn("s1", "", "")
	if h.tt.HasText("Claude Code") || !open(agent) || v.panes[1].session.id != agent.id || len(v.agentSessions()) != 1 {
		t.Fatalf("after the agent in sight quit the window shows %q", h.tt.Texts())
	}
	glyph("Codex, Hidden")

	// With four Panes side by side, a Hidden session takes half of the
	// last one's room, under it.
	for len(v.panes) < maxPanesAcross {
		n := len(v.panes)
		h.click(h.besideLast())
		h.settle("another Pane's shell", func() bool { return len(v.panes) == n+1 && v.panes[n].session != nil })
	}
	codex := v.sessions[slices.IndexFunc(v.sessions, func(s *session) bool { return s.agent == "codex" })]
	shells := len(h.backend.opened())
	h.click("Codex, Hidden")
	h.settle("the session's Pane", func() bool { return len(v.panes) == maxPanesAcross+1 && v.panes[maxPanesAcross].session == codex })
	above, ok := h.tt.Find(paneName(maxPanesAcross-1) + " of Research")
	came, ok2 := h.tt.Find(paneName(maxPanesAcross) + " of Research")
	if !ok || !ok2 || came.X != above.X || came.W != above.W || came.Y < above.Y+above.H || len(h.backend.opened()) != shells {
		t.Fatalf("with four Panes side by side, a Hidden session came to %+v, not under the last Pane at %+v; %d shells were opened for it", came, above, len(h.backend.opened())-shells)
	}
	glyph("Codex, in " + paneName(maxPanesAcross))
	h.click("Hide the session of " + paneName(maxPanesAcross))
	h.settle("the Pane's own shell", func() bool { s := v.panes[maxPanesAcross].session; return s != nil && s != codex })

	// With sixteen Panes there is no room for a Hidden session to show
	// itself: its glyph says to drag it, and a click does nothing.
	h.fill()
	if told := h.told("Codex, Hidden"); !strings.Contains(told, "Codex · Hidden — drag onto a Pane to show") {
		t.Errorf("with sixteen Panes the hidden glyph says %s", told)
	}
	h.park()
	h.click("Codex, Hidden")
	h.settle("a frame", func() bool { return true })
	if len(v.panes) != maxPanesAcross*maxPanesDown || v.paneOf(codex) != nil {
		t.Fatalf("a click on a hidden glyph made a seventeenth Pane")
	}
	glyph("Codex, Hidden")

	// A sandbox that stops takes every session with it, the Hidden ones
	// too.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	h.settle("the sessions to close", func() bool { return len(v.sessions) == 0 })
	for _, conn := range h.backend.opened() {
		if open(conn) {
			t.Errorf("the session %s outlived its sandbox", conn.id)
		}
	}
}

// A Hidden session that asks for its user, or whose agent ended, wears
// the Attention mark on its glyph, and its sandbox's Card wears it,
// until the session is looked at: shown in a Pane. An agent that ended
// out of sight keeps its glyph until then, since what it last said is
// on that screen.
func TestAHiddenSessionAsksThroughItsGlyph(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.tt.Resize(1280, 900)
	h.runs("s1")
	v := h.d.view("s1")
	hidden := func(agent string) *fakeConn {
		t.Helper()
		conn := h.connOf("s1", 0)
		h.agentIn("s1", agent)
		h.click("Hide the session of Pane 1")
		h.settle("the Pane's own shell", func() bool { return v.panes[0].session != nil && v.panes[0].session.id != conn.id })
		return conn
	}

	// It rings out of sight: its glyph says so, and the sandbox needs
	// its user. Shown, it has been looked at.
	agent := hidden("opencode")
	agent.shell.Write([]byte("\a"))
	h.settle("the ring to be told", func() bool { return h.needs("s1") == "Session needs attention" })
	if _, ok := h.tt.Find("OpenCode, Hidden, needs attention"); !ok || h.marks() != 1 || !h.markedAfter("Research") {
		t.Fatalf("a Hidden session rang: the window shows %q", h.tt.Texts())
	}
	h.click("OpenCode, Hidden, needs attention")
	h.settle("the session to be looked at", func() bool { return h.needs("s1") == "" })
	if _, ok := h.tt.Find("OpenCode, in Pane 2"); !ok || h.marks() != 0 {
		t.Fatalf("after it was shown the window shows %q", h.tt.Texts())
	}
	h.click("Close Pane 1")
	h.settle("the Pane to close", func() bool { return len(v.panes) == 1 })

	// Its agent ends out of sight: the session keeps its glyph, with the
	// mark, and says so. Looked at, it is a plain shell's.
	h.click("Hide the session of Pane 1")
	h.settle("the Pane's own shell", func() bool { return v.panes[0].session != nil && v.panes[0].session.id != agent.id })
	h.agentIn("s1", "")
	// The workstation says of the Hidden session that no agent runs in
	// it any more.
	status := sandbox.WorkstationStatus{Sessions: []sandbox.SessionState{{ID: agent.id}, {ID: v.panes[0].session.id}}}
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &status})
	h.settle("the end to be told", func() bool { return h.needs("s1") == "Agent exited" })
	if _, ok := h.tt.Find("OpenCode, Hidden, agent exited"); !ok || h.marks() != 1 {
		t.Fatalf("an agent ended out of sight: the window shows %q", h.tt.Texts())
	}
	if facts := h.facts("Research"); !strings.Contains(facts, "Needs attention|Agent exited") {
		t.Errorf("the Card says %s", facts)
	}
	// Said again, it is still so.
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &status})
	h.settle("a frame", func() bool { return true })
	h.click("OpenCode, Hidden, agent exited")
	h.settle("the session to be looked at", func() bool { return h.needs("s1") == "" && len(v.agentSessions()) == 0 })
	if h.tt.HasText("OpenCode") || len(v.panes) != 2 || v.panes[1].session.id != agent.id {
		t.Fatalf("after the session whose agent ended was shown the window shows %q", h.tt.Texts())
	}
	if _, closed := agent.state(); closed {
		t.Error("the session whose agent ended was closed when it was looked at")
	}
	h.click("Close Pane 1")
	h.settle("the Pane to close", func() bool { return len(v.panes) == 1 })

	// Its shell ends out of sight, with its agent: the session is kept,
	// for its last screen, until it is looked at; its Pane then offers a
	// new session in its place.
	h.agentIn("s1", "grok")
	h.click("Hide the session of Pane 1")
	h.settle("the Pane's own shell", func() bool { return v.panes[0].session != nil && v.panes[0].session.id != agent.id })
	agent.shell.Write([]byte("the agent's last words"))
	screen := v.sessions[0].term
	h.settle("its last words", func() bool { return strings.Contains(screen.Text(), "last words") })
	agent.shell.Close()
	h.settle("the end to be told", func() bool { return h.needs("s1") == "Agent exited" })
	if _, ok := h.tt.Find("Grok, Hidden, agent exited"); !ok || len(v.sessions) != 2 {
		t.Fatalf("a Hidden session's shell ended: the window shows %q", h.tt.Texts())
	}
	h.click("Grok, Hidden, agent exited")
	h.settle("the session to be looked at", func() bool { return h.needs("s1") == "" && len(v.panes) == 2 })
	if !strings.Contains(v.panes[1].session.term.Text(), "last words") || !h.tt.HasText("New Session in Pane 2") || h.tt.HasText("Grok") {
		t.Fatalf("the session that ended out of sight shows %q", h.tt.Texts())
	}
	opened := len(h.backend.opened())
	h.click("New Session in Pane 2")
	h.settle("the Pane's new shell", func() bool {
		return len(h.backend.opened()) == opened+1 && v.panes[1].session != nil && v.panes[1].session.id != agent.id && len(v.sessions) == 2
	})
}

// An agent raises its hand by the sandbox's Link, which names its
// Terminal Session: the session then asks for its user as one that rang
// does, on its sandbox's Card and, where it is Hidden, on its glyph,
// until it is looked at. It carries no words, and a hand of a session
// the sandbox does not hold marks nothing.
func TestARaisedHandMarksItsSession(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Scraper")})
	h.tt.Resize(1280, 900)
	h.runs("s1", "s2")
	v := h.d.view("s1")
	agent := h.connOf("s1", 0)
	raise := func(sandboxID, session string) {
		h.d.Apply(sandbox.Update{SandboxID: sandboxID, Hand: &sandbox.Hand{Session: session}})
		h.settle("a frame", func() bool { return true })
	}

	// In sight, it is seen as it is raised.
	raise("s1", agent.id)
	if why := h.needs("s1"); why != "" || h.marks() != 0 {
		t.Fatalf("a hand raised in sight: %q, %d marks", why, h.marks())
	}
	// With another sandbox shown, it marks its sandbox's Card until the
	// session is looked at.
	h.click("Scraper")
	raise("s1", agent.id)
	if why := h.needs("s1"); why != "Session needs attention" || h.marks() != 1 || !h.markedAfter("Research") {
		t.Fatalf("a hand raised while another sandbox was shown: %q, %d marks", why, h.marks())
	}
	if why := h.needs("s2"); why != "" {
		t.Errorf("the sandbox that was shown needs its user for %q", why)
	}
	// A hand of a session the sandbox does not hold is nobody's: not
	// one of another sandbox's either.
	raise("s2", agent.id)
	raise("s2", "no-such-session")
	if why := h.needs("s2"); why != "" {
		t.Errorf("a hand of a session that is not the sandbox's marked it: %q", why)
	}
	h.click("Research")
	h.settle("the session to be looked at", func() bool { return h.needs("s1") == "" })

	// Hidden, the session wears the mark on its glyph.
	h.agentIn("s1", "claude")
	h.click("Hide the session of Pane 1")
	h.settle("the Pane's own shell", func() bool { return v.panes[0].session != nil && v.panes[0].session.id != agent.id })
	raise("s1", agent.id)
	if _, ok := h.tt.Find("Claude Code, Hidden, needs attention"); !ok || h.marks() != 1 || h.needs("s1") != "Session needs attention" {
		t.Fatalf("a Hidden session's hand: the window shows %q", h.tt.Texts())
	}
	if facts := h.facts("Research"); !strings.Contains(facts, "Needs attention|Session needs attention") {
		t.Errorf("the Card says %s", facts)
	}
	h.click("Claude Code, Hidden, needs attention")
	h.settle("the session to be looked at", func() bool { return h.needs("s1") == "" && h.marks() == 0 })
}

// marks is how many Attention marks the window shows.
func (h *harness) marks() int {
	n := 0
	for _, text := range h.tt.Texts() {
		if text == attentionLabel {
			n++
		}
	}
	return n
}

// markedAfter is whether the Attention mark is what the window shows
// next after a text: the mark of a Card comes right after its name.
func (h *harness) markedAfter(text string) bool {
	texts := h.tt.Texts()
	for i, other := range texts {
		if other == text && i+1 < len(texts) && texts[i+1] == attentionLabel {
			return true
		}
	}
	return false
}

// needs is why a sandbox's sessions need its user, or "" if none do.
func (h *harness) needs(id string) string {
	if needs, why := h.d.view(id).sessionAttention(); needs {
		return why
	}
	return ""
}

// A Terminal Session that rings, or sends a notification, while it is
// not in sight marks its sandbox, until the user looks at it. The app
// learns that it did from the terminal, and shows nothing of what the
// notification said.
func TestASessionThatRingsMarksItsSandbox(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Scraper")})
	h.tt.Resize(1280, 900)
	h.runs("s1", "s2")
	v := h.d.view("s1")
	shell, screen := h.connOf("s1", 0), v.panes[0].session.term
	said := 0
	// say has the session's program print something, and waits until the
	// terminal has told the app of it: by then a frame has been built
	// with the session in sight or out of it.
	say := func(what string) {
		t.Helper()
		said++
		tag := "said" + strconv.Itoa(said)
		shell.shell.Write([]byte(what + tag))
		h.settle("the terminal to take "+tag, func() bool { return strings.Contains(screen.Text(), tag) })
		// The terminal tells of a ring on a goroutine of its own.
		for range 20 {
			time.Sleep(2 * time.Millisecond)
			h.settle("a frame", func() bool { return true })
		}
	}

	// In sight, a ring is seen as it comes: nothing is marked.
	say("\a")
	if why := h.needs("s1"); why != "" || h.marks() != 0 {
		t.Fatalf("a session in sight rang: the sandbox needs its user for %q, and the window shows %d marks", why, h.marks())
	}

	// With another sandbox shown, it marks its sandbox's Card, until the
	// user looks at it again.
	h.click("Scraper")
	say("\a")
	if why := h.needs("s1"); why != "Session needs attention" || h.marks() != 1 || !h.markedAfter("Research") {
		t.Fatalf("a session rang while another sandbox was shown: its sandbox needs its user for %q, with %d marks", why, h.marks())
	}
	if why := h.needs("s2"); why != "" {
		t.Errorf("the sandbox that was shown needs its user for %q", why)
	}
	h.click("Research")
	if why := h.needs("s1"); why != "" || h.marks() != 0 {
		t.Errorf("after the user looked: %q, %d marks", why, h.marks())
	}

	// A notification marks as a ring does, and its words stay in the
	// terminal: OSC 9, and OSC 777.
	for _, notification := range []string{"\x1b]9;PWNED-BY-OSC9\x07", "\x1b]777;notify;PWNED-TITLE;PWNED-BODY\x07"} {
		h.click("Scraper")
		say(notification)
		if why := h.needs("s1"); why != "Session needs attention" {
			t.Fatalf("a session sent %q while another sandbox was shown: its sandbox needs its user for %q", notification, why)
		}
		if shown := strings.Join(h.tt.Texts(), "|"); strings.Contains(shown, "PWNED") {
			t.Fatalf("the window shows a notification's words: %q", shown)
		}
		h.click("Research")
		if why := h.needs("s1"); why != "" {
			t.Errorf("after the user looked: %q", why)
		}
	}

	// A session in any Pane that is shown is in sight.
	h.click(h.besideLast())
	h.settle("a second Pane", func() bool { return len(v.panes) == 2 && v.panes[1].session != nil })
	say("\a")
	if why := h.needs("s1"); why != "" || h.marks() != 0 {
		t.Errorf("a session rang in a Pane beside the one with the keyboard: %q, %d marks", why, h.marks())
	}

	// Behind the Setup, nothing of the Sandbox Terminal is in sight.
	h.click("Setup")
	h.settle("the Setup", func() bool { return h.tt.HasText("Interfaces") })
	say("\a")
	if why := h.needs("s1"); why != "Session needs attention" || h.marks() != 1 {
		t.Errorf("a session rang behind the Setup: %q, %d marks", why, h.marks())
	}
	h.click("Setup")
	h.settle("a frame", func() bool { return true })
	if why := h.needs("s1"); why != "" {
		t.Errorf("after the Sandbox Terminal was shown again: %q", why)
	}

	// A locked gate also marks the sandbox, and looking does not clear it.
	h.click("Scraper")
	say("\a")
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockExitAddressMismatch}})
	h.tt.Frame()
	if !h.d.view("s1").needsUser() || h.marks() != 1 {
		t.Errorf("a locked gate and a ring: needs=%v marks=%d", h.d.view("s1").needsUser(), h.marks())
	}
	h.click("Research")
	h.settle("a frame", func() bool { return true })
	if !h.d.view("s1").needsUser() || h.marks() != 1 || h.needs("s1") != "" {
		t.Errorf("a locked gate that was looked at: needs=%v marks=%d session=%q", h.d.view("s1").needsUser(), h.marks(), h.needs("s1"))
	}
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateOpen}})
	h.tt.Frame()
	if h.d.view("s1").needsUser() || h.marks() != 0 {
		t.Errorf("once the gate opened: needs=%v marks=%d", h.d.view("s1").needsUser(), h.marks())
	}
}

// No two sandboxes have one name: a Card is told from another by its
// name. A new sandbox and a clone get a name that is free.
func TestNamesTellSandboxesApart(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Writer")})
	h.click("Writer")
	saves := h.backend.saveCount()
	h.replace("Name", "research")
	h.click("Save")
	h.tt.Frame()
	if !strings.Contains(strings.Join(h.tt.Texts(), "|"), "Another sandbox has this name") {
		t.Errorf("the form does not say that another sandbox has the name: %q", h.tt.Texts())
	}
	if h.backend.saveCount() != saves || h.d.configs[1].Name != "Writer" {
		t.Fatalf("a name somebody has was saved: %+v", h.d.configs[1])
	}
	h.replace("Name", "Second Writer")
	h.click("Save")
	h.settle("the name to be saved", func() bool { return h.backend.saveCount() == saves+1 && h.d.configs[1].Name == "Second Writer" })

	// A new sandbox and a clone take names nobody has.
	h.d.configs[0].Name = "Sandbox 3"
	h.d.touch()
	h.d.create()
	h.d.clone("s2")
	h.d.clone("s2")
	var names []string
	for _, cfg := range h.d.configs[2:] {
		names = append(names, cfg.Name)
	}
	if got := strings.Join(names, "|"); got != "Sandbox 1|Second Writer copy|Second Writer copy 2" {
		t.Errorf("the new sandboxes are named %s", got)
	}
}

// A Terminal Session that ends by itself while its sandbox is not shown
// marks the sandbox, until it is shown. One whose Pane the user closed,
// or that its sandbox's stop ended, marks nothing.
func TestASessionThatEndsMarksItsSandbox(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Scraper")})
	h.tt.Resize(1280, 900)
	h.runs("s1", "s2")
	v := h.d.view("s1")
	// another opens a second Pane, whose shell the test then ends.
	another := func() *fakeConn {
		t.Helper()
		for len(v.panes) > 1 {
			n := len(v.panes)
			h.click("Close Pane " + strconv.Itoa(n))
			h.settle("the Pane to close", func() bool { return len(v.panes) == n-1 })
		}
		h.click(h.besideLast())
		h.settle("a second Pane's shell", func() bool { return len(v.panes) == 2 && v.panes[1].session != nil })
		return h.connOf("s1", 1)
	}

	// Its shell exits while its sandbox is shown: its Pane says so, and
	// there is nothing more to say.
	shell := another()
	shell.shell.Close()
	h.settle("the session to go", func() bool { return v.panes[1].session == nil })
	h.settle("a frame", func() bool { return true })
	if why := h.needs("s1"); why != "" || !h.tt.HasText(paneEnded) {
		t.Errorf("a session ended in sight: %q; the window shows %q", why, h.tt.Texts())
	}

	// While another sandbox is shown: the sandbox says so until it is.
	shell = another()
	h.click("Scraper")
	shell.shell.Close()
	h.settle("the session to go", func() bool { return v.panes[1].session == nil })
	if why := h.needs("s1"); why != "Session exited" {
		t.Fatalf("a session ended while another sandbox was shown: %q", why)
	}
	if why := h.needs("s2"); why != "" {
		t.Errorf("the sandbox that was shown needs its user for %q", why)
	}
	h.click("Research")
	h.settle("a frame", func() bool { return true })
	if why := h.needs("s1"); why != "" {
		t.Errorf("after the sandbox was shown: %q", why)
	}

	// A session whose Pane the user closed did not end by itself.
	another()
	h.click("Close Pane 2")
	h.settle("the Pane to close", func() bool { return len(v.panes) == 1 })
	h.click("Scraper")
	for range 10 {
		time.Sleep(2 * time.Millisecond)
		h.settle("a frame", func() bool { return true })
	}
	if why := h.needs("s1"); why != "" {
		t.Errorf("a session whose Pane the user closed: %q", why)
	}

	// Neither did one its sandbox's stop ended.
	h.click("Research")
	another()
	h.click("Scraper")
	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateStopped}})
	h.settle("the sessions to close", func() bool { return len(v.sessions) == 0 })
	for range 10 {
		time.Sleep(2 * time.Millisecond)
		h.settle("a frame", func() bool { return true })
	}
	if why := h.needs("s1"); why != "" {
		t.Errorf("a session that its sandbox's stop ended: %q", why)
	}
}

// The app reads nothing a Terminal Session prints. The dashboard shows a
// terminal, and takes from it that its program rang, sent a notification
// or ended, and the address of a link its user Command-clicked there,
// which one function takes: no screen, no history, no title, no folder,
// no link the pointer only rests on, and not what a notification says.
// Only the tests read a screen.
func TestTheDashboardReadsNoTerminal(t *testing.T) {
	// What a terminal gives of what its program printed, each a call
	// without arguments.
	reads := map[string]bool{
		"Text": true, "Snapshot": true, "History": true, "Title": true, "Dir": true,
		"NewMirror": true, "SearchStatus": true, "HoveredLink": true,
	}
	forbidden := map[string]bool{"ClipboardRead": true, "OnClipboardRequest": true, "OnCopy": true, "OnSearch": true, "OnHoverLink": true, "OnShellStatus": true, "OnProgramStatus": true}
	isClipboardText := func(sel *ast.SelectorExpr, args []ast.Expr) bool {
		if sel.Sel.Name != "Text" || len(args) != 0 {
			return false
		}
		call, ok := sel.X.(*ast.CallExpr)
		if !ok || len(call.Args) != 0 {
			return false
		}
		csel, ok := call.Fun.(*ast.SelectorExpr)
		return ok && csel.Sel.Name == "Clipboard"
	}
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	files, shows, notified, links, pastes, drops, termOptions := 0, 0, 0, 0, 0, 0, 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files++
		ast.Inspect(file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				sel, ok := n.Type.(*ast.SelectorExpr)
				if ok {
					if x, ok := sel.X.(*ast.Ident); ok && x.Name == "terminal" && sel.Sel.Name == "Options" {
						termOptions++
					}
				}
			case *ast.CallExpr:
				sel, ok := n.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if x, ok := sel.X.(*ast.Ident); ok && x.Name == "terminal" && sel.Sel.Name == "View" {
					shows++
				}
				if sel.Sel.Name == "Search" || reads[sel.Sel.Name] && len(n.Args) == 0 && !isClipboardText(sel, n.Args) {
					t.Errorf("%s calls %s(): the dashboard reads what a Terminal Session printed", name, sel.Sel.Name)
				}
			case *ast.AssignStmt:
				for i, lhs := range n.Lhs {
					sel, ok := lhs.(*ast.SelectorExpr)
					if !ok || i >= len(n.Rhs) {
						continue
					}
					if forbidden[sel.Sel.Name] {
						t.Errorf("%s sets terminal option %s", name, sel.Sel.Name)
					}
					switch sel.Sel.Name {
					case "OnTitle":
						t.Errorf("%s takes a terminal's title, which its program wrote", name)
					case "OpenLink":
						// The one taker of a link: openLink, which
						// TestALinkOpensInTheSandboxsBrowser holds.
						links++
						if fn, ok := n.Rhs[i].(*ast.SelectorExpr); !ok || fn.Sel.Name != "openLink" {
							t.Errorf("%s: a link that was clicked is taken by something other than openLink", name)
						}
					case "OnPaste":
						pastes++
						if fn, ok := n.Rhs[i].(*ast.SelectorExpr); !ok || fn.Sel.Name != "onPaste" {
							t.Errorf("%s: terminal OnPaste is handled by something other than onPaste", name)
						}
					case "OnDrop":
						drops++
						if fn, ok := n.Rhs[i].(*ast.SelectorExpr); !ok || fn.Sel.Name != "onDrop" {
							t.Errorf("%s: terminal OnDrop is handled by something other than onDrop", name)
						}
					case "OnNotify":
						notified++
						fn, ok := n.Rhs[i].(*ast.FuncLit)
						if !ok {
							t.Errorf("%s: OnNotify is not a function written there, whose parameters could be seen", name)
							continue
						}
						for _, field := range fn.Type.Params.List {
							for _, param := range field.Names {
								if param.Name != "_" {
									t.Errorf("%s takes %q of a notification, which the terminal's program wrote", name, param.Name)
								}
							}
						}
					}
				}
			case *ast.KeyValueExpr:
				key, ok := n.Key.(*ast.Ident)
				if !ok {
					return true
				}
				if forbidden[key.Name] || key.Name == "OnTitle" || key.Name == "OnNotify" || key.Name == "OpenLink" || key.Name == "OnPaste" || key.Name == "OnDrop" {
					t.Errorf("%s sets %s where the test does not look at it", name, key.Name)
				}
			}
			return true
		})
	}
	if files < 10 || shows != 1 || notified != 1 || links != 1 || pastes != 1 || drops != 1 || termOptions < 1 {
		t.Errorf("read %d files, with %d views of a terminal, %d takers of a notification, %d of a link, %d of OnPaste, %d of OnDrop and %d terminal.Options: the test is not holding the dashboard's terminal policy", files, shows, notified, links, pastes, drops, termOptions)
	}
}

// A link that a sandbox's user Command-clicks in a Pane is never opened
// by this Mac. A web address, as it was printed, while the sandbox's Web
// Test Browser is ready (and enough memory, or its Viewport window is
// already shown), opens in a new Browser Tab in the standalone Viewport
// window without dividing Panes. Without the key nothing happens. Anything
// else that was clicked, or a web address while the browser is not ready
// or memory is nearly full, goes to this Mac's clipboard, and the Pane's
// strip says so for a moment. The address reaches the browser, and is in
// the window only where the browser's own words are: the Address Bar.
func TestALinkOpensInTheSandboxsBrowser(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg, gated("s2", "Unready")})
	h.tt.Resize(1280, 900)
	home := viewport.BrowserTab{ID: "t1", Title: "Example Domain", Address: "https://example.com/"}
	h.backend.browse(home)
	v := h.d.view("s1")
	v.running = cfg
	h.runs("s1")
	h.ready("s1")

	// prints fills the first lines of a Pane of the sandbox shown with
	// one hyperlink, whose words say nothing of where it leads, and click
	// clicks in the middle of them. A terminal keeps only so many cells
	// of hyperlinks: the link is some lines long, and no screens.
	printed := 0
	prints := func(pane int, address string) {
		t.Helper()
		id := h.d.selected.Peek()
		screen := h.d.view(id).panes[pane].session.term
		// Each link's words are its own, so that the one before is seen
		// to be gone.
		printed++
		words := "Click here to authenticate " + strconv.Itoa(printed) + " "
		h.connOf(id, pane).shell.Write([]byte("\x1b[2J\x1b[H\x1b]8;;" + address + "\x1b\\" + strings.Repeat(words, 40) + "\x1b]8;;\x1b\\"))
		h.settle("the link to be printed", func() bool {
			return strings.Contains(strings.Join(strings.Fields(screen.Text()), " "), "authenticate "+strconv.Itoa(printed)+" Click")
		})
	}
	click := func(mods ui.Modifiers, pane int) {
		t.Helper()
		at, ok := h.tt.Find(paneName(pane) + " of " + h.d.config(h.d.selected.Peek()).Name)
		if !ok {
			t.Fatalf("no %s in the window: %q", paneName(pane), h.tt.Texts())
		}
		h.clickAtWith(mods, at.X+at.W/2, at.Y+stripHeight+40)
		h.tt.Frame()
	}
	// nowhereElse is that no text of the window but the Address Bar's
	// holds a part of an address.
	nowhereElse := func(part, bar string) {
		t.Helper()
		for _, text := range h.tt.Texts() {
			if strings.Contains(text, part) && text != bar {
				t.Errorf("the window says %q", text)
			}
		}
	}
	// thisMac is that this Mac was asked to open nothing.
	thisMac := func() {
		t.Helper()
		if opened := h.tt.OpenedURLs(); len(opened) != 0 {
			t.Fatalf("this Mac was asked to open %q", opened)
		}
	}
	typed := func(pane int, text string) {
		t.Helper()
		conn := h.connOf("s1", pane)
		before, _ := conn.state()
		h.tt.Type(text)
		h.settle("what was typed to reach "+paneName(pane), func() bool { now, _ := conn.state(); return now == before+text })
	}

	// An address with escapes of its own, as one to sign in at has.
	link := "https://accounts.example.com/o/auth?redirect_uri=http%3A%2F%2Flocalhost%3A8085%2Fcallback&scope=a%20b+c#state"
	prints(0, link)
	click(0, 0)
	h.settle("a frame", func() bool { return true })
	if got := h.backend.linksOpened(); len(got) != 0 || len(v.panes) != 1 || h.tt.Clipboard() != "" {
		t.Fatalf("a click without Command opened %q in the browser, in %d Panes, with %q on the clipboard", got, len(v.panes), h.tt.Clipboard())
	}
	thisMac()

	// With Command: opens in the standalone Viewport window without dividing
	// Terminal Panes. The keyboard in the main window stays in the terminal.
	click(ui.Super, 0)
	h.settle("the link to open in the standalone Viewport window", func() bool {
		return h.d.viewport != nil && h.vpTT != nil && h.d.viewport.address.Peek() == link && h.d.viewport.bitmap.Peek() != nil
	})
	vw := h.d.viewport
	if len(v.panes) != 1 || v.panes[0].session == nil {
		t.Fatalf("opening a link divided Terminal Panes: panes=%d", len(v.panes))
	}
	if got := h.backend.linksOpened(); len(got) != 1 || got[0] != "s1 "+link {
		t.Fatalf("the browser was asked for %q, want the link as it was printed, once", got)
	}
	if opens := h.backend.opens(); len(opens) != 1 || opens[0].tab != "link1" || vw.tab != "link1" {
		t.Fatalf("the Viewport shows the Browser Tab %q by %d streams, want the link's", vw.tab, len(opens))
	}
	thisMac()
	if h.tt.Clipboard() != "" {
		t.Errorf("a link that opened in the browser was copied too: %q", h.tt.Clipboard())
	}
	typed(0, "still here")
	// The address appears nowhere in the main window, and only in the Address
	// Bar of the Viewport window.
	nowhereElse("accounts.example.com", "")
	for _, text := range h.vpTT.Texts() {
		if strings.Contains(text, "accounts.example.com") && text != link {
			t.Errorf("the Viewport window says %q", text)
		}
	}

	// The next link focuses the existing Viewport window and opens a new Browser
	// Tab there; no second window and no Pane split.
	prevFocused := h.vpWin.focused
	next := "https://accounts.example.com/next"
	prints(0, next)
	click(ui.Super, 0)
	h.settle("the next link to open in the Viewport window", func() bool {
		return len(h.backend.linksOpened()) == 2 && vw.tab == "link2" && vw.address.Peek() == next
	})
	if len(v.panes) != 1 || h.d.viewport != vw || h.vpOpens != 1 || h.vpWin.focused <= prevFocused {
		t.Fatalf("second link: panes=%d vpOpens=%d focused=%d (was %d)", len(v.panes), h.vpOpens, h.vpWin.focused, prevFocused)
	}
	thisMac()

	// A browser that opens nothing: that is said in the Viewport window,
	// and trying again shows the browser as it was.
	h.backend.mu.Lock()
	h.backend.tabErr = errors.New("the browser does not answer")
	h.backend.mu.Unlock()
	prints(0, link)
	click(ui.Super, 0)
	h.settle("the failure to be said", func() bool { return h.vpTT.HasText("Could not open Browser Tab: the browser does not answer") })
	h.vpClick("Try Again")
	h.settle("the browser again", func() bool { _, ok := h.vpTT.Find(viewportLabel); return ok })
	h.backend.mu.Lock()
	h.backend.tabErr = nil
	h.backend.mu.Unlock()
	thisMac()
	asked := len(h.backend.linksOpened())

	// A link that is no web address is nobody's to open: it goes to this
	// Mac's clipboard, and the Pane's strip says so, in the app's own
	// word, for a moment.
	prints(0, "mailto:someone@example.com")
	click(ui.Super, 0)
	h.settle("the link that is no web address to be copied", func() bool { return h.tt.Clipboard() == "mailto:someone@example.com" })
	said, ok := h.tt.Find(copiedSays)
	strip, _ := h.tt.Find("Pane 1 of Research")
	if !ok || said.Y < strip.Y || said.Y+said.H > strip.Y+stripHeight || said.X < strip.X || said.X > strip.X+strip.W {
		t.Errorf("that the link was copied is said at %+v, not in the strip of its Pane at %+v: %q", said, strip, h.tt.Texts())
	}
	nowhereElse("someone@example.com", "")
	thisMac()
	h.settle("the strip to say no more of it", func() bool { return !h.tt.HasText(copiedSays) })
	if got := h.backend.linksOpened(); len(got) != asked {
		t.Errorf("the browser was asked for %q", got)
	}
	// So does what looks like the path of a file, which a terminal takes
	// for a link too.
	h.connOf("s1", 0).shell.Write([]byte("\x1b[2J\x1b[H" + strings.Repeat("/workspace/project/main.go ", 40)))
	h.settle("the path to be printed", func() bool { return strings.Contains(v.panes[0].session.term.Text(), "main.go /workspace") })
	click(ui.Super, 0)
	h.settle("the path to be copied", func() bool { return strings.Contains(h.tt.Clipboard(), "/workspace/project/main.go") })
	thisMac()
	h.settle("the strip to say no more of it", func() bool { return !h.tt.HasText(copiedSays) })

	// Even with tight Terminal Panes (after closing the Viewport window),
	// Command-clicking a web link still opens the standalone Viewport window
	// without touching the Panes.
	h.vpClose()
	h.settle("Viewport window closed", func() bool { return h.d.viewport == nil })
	h.click(beside(0))
	h.settle("a second Pane", func() bool { return len(v.panes) == 2 && v.panes[1].session != nil })
	h.click(below(0))
	h.settle("a third Pane", func() bool { return len(v.panes) == 3 && v.panes[1].session != nil })
	prints(0, link)
	click(ui.Super, 0)
	h.settle("the link to reopen standalone Viewport window", func() bool {
		return h.d.viewport != nil && h.vpTT != nil && len(h.backend.linksOpened()) == asked+1 && h.d.viewport.address.Peek() == link
	})
	if len(v.panes) != 3 {
		t.Fatalf("opening link changed pane count to %d, want 3", len(v.panes))
	}
	asked = len(h.backend.linksOpened())
	thisMac()

	// A sandbox whose Web Test Browser is not ready: its link goes to the clipboard too.
	h.d.selected.Set("s2")
	h.runs("s2")
	h.settle("the other sandbox's shell", func() bool { return h.d.view("s2").panes[0].session != nil })
	h.tt.SetClipboard("")
	prints(0, next)
	click(ui.Super, 0)
	h.settle("the link of a sandbox whose browser is not ready to be copied", func() bool { return h.tt.Clipboard() == next })
	if got := h.backend.linksOpened(); len(got) != asked || len(h.d.view("s2").panes) != 1 {
		t.Errorf("a sandbox whose browser is not ready had %q opened in one", got[asked:])
	}
	thisMac()

	// Whatever the link, the terminal is told that it was taken: what is
	// left to a terminal, it opens with this Mac's.
	for _, id := range []string{"s1", "s2"} {
		session := h.d.view(id).panes[0].session
		for _, any := range []string{link, "http://example.com/", "mailto:someone@example.com", "file:///etc/passwd", "ssh://host", "./a.txt", "javascript:alert(1)", ""} {
			if !session.openLink(any) {
				t.Errorf("the link %q of %s was left to the terminal", any, id)
			}
		}
	}
	h.settle("a frame", func() bool { return true })
	thisMac()
}

// order is the order in which the window shows some texts, top to
// bottom, each once.
func (h *harness) order(texts ...string) string {
	h.t.Helper()
	type placed struct {
		text string
		y    float32
	}
	var found []placed
	for _, text := range texts {
		box, ok := h.tt.Find(text)
		if !ok {
			h.t.Fatalf("the window does not show %q: %q", text, h.tt.Texts())
		}
		found = append(found, placed{text, box.Y})
	}
	slices.SortStableFunc(found, func(a, b placed) int {
		switch {
		case a.y < b.y:
			return -1
		case a.y > b.y:
			return 1
		}
		return 0
	})
	var out []string
	for _, f := range found {
		out = append(out, f.text)
	}
	return strings.Join(out, " ")
}

// The Cards of the sandboxes that need their user come first, each with
// the Attention mark, and say why to whoever rests the pointer on them;
// the others keep the order they were made in, and what the page shows
// does not change as Cards move.
func TestCardsThatNeedYouComeFirst(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Alpha"), gated("s2", "Bravo"), gated("s3", "Charlie")})
	h.tt.Resize(1280, 900)
	h.runs("s1", "s2", "s3")
	if got := h.order("Alpha", "Bravo", "Charlie"); got != "Alpha Bravo Charlie" || h.marks() != 0 {
		t.Fatalf("with nothing to say the Cards are %q, with %d marks", got, h.marks())
	}

	// A gate locks: its Card comes first, with the Attention mark and the
	// glyph of its state after its name, on one line, and says why.
	h.d.Apply(sandbox.Update{SandboxID: "s3", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockExitAddressMismatch}})
	h.tt.Frame()
	if got := h.order("Alpha", "Bravo", "Charlie"); got != "Charlie Alpha Bravo" {
		t.Fatalf("with Charlie's gate locked the Cards are %q", got)
	}
	name, _ := h.tt.Find("Charlie")
	state, stated := h.tt.Find("GATE LOCKED [Exit Address Mismatch]")
	mark, marked := h.tt.Find(attentionLabel)
	next, _ := h.tt.Find("Alpha")
	level := func(box ui.Rect) bool { return box.Y < name.Y+name.H && box.Y+box.H > name.Y && box.Y+box.H <= next.Y }
	if !stated || !marked || h.marks() != 1 || !level(mark) || !level(state) || name.X+name.W > mark.X || mark.X+mark.W > state.X || state.X+state.W > h.d.sidebarWidth.Peek() {
		t.Fatalf("Charlie's Card: its name at %+v, the mark at %+v, its state at %+v, the next Card at %+v: %q", name, mark, state, next, h.tt.Texts())
	}
	if facts := h.facts("Charlie"); !strings.Contains(facts, "State|GATE LOCKED [Exit Address Mismatch]") || strings.Contains(facts, "Needs attention|Gate locked") {
		t.Errorf("Charlie's Card says %s", facts)
	}
	if facts := h.facts("Bravo"); strings.Contains(facts, "Needs attention") {
		t.Errorf("the Card of a sandbox that does not need its user says %s", facts)
	}
	// The page still shows the sandbox it showed.
	if _, ok := h.tt.Find("Pane 1 of Alpha"); h.d.selected.Peek() != "s1" || !ok {
		t.Errorf("the page shows %q after a Card moved", h.d.selected.Peek())
	}

	// A session of Bravo's rings while Alpha is shown: Bravo's Card joins
	// Charlie's, in the order the sandboxes were made.
	// The pointer leaves the Cards, which move under it: the one that
	// comes under it would say its facts.
	h.park()
	h.connOf("s2", 0).shell.Write([]byte("\a"))
	h.settle("the ring to be told", func() bool { return h.needs("s2") != "" })
	if got := h.order("Alpha", "Bravo", "Charlie"); got != "Bravo Charlie Alpha" || h.marks() != 2 {
		t.Fatalf("with Bravo ringing and Charlie locked the Cards are %q, with %d marks: %q", got, h.marks(), h.tt.Texts())
	}
	// Resting the pointer on a Card is not looking at its sandbox.
	if facts := h.facts("Bravo"); !strings.Contains(facts, "Needs attention|Session needs attention") || h.needs("s2") == "" {
		t.Fatalf("Bravo's Card says %s", facts)
	}

	// Clicking Bravo's Card shows Bravo, where the session is in sight:
	// its Card goes back to its place.
	h.click("Bravo")
	h.settle("Bravo's page", func() bool { _, ok := h.tt.Find("Pane 1 of Bravo"); return h.d.selected.Peek() == "s2" && ok })
	h.park()
	if got := h.order("Alpha", "Bravo", "Charlie"); got != "Charlie Alpha Bravo" || h.marks() != 1 {
		t.Errorf("after Bravo was looked at the Cards are %q, with %d marks", got, h.marks())
	}

	// A session of Alpha's ends while Bravo is shown.
	h.connOf("s1", 0).shell.Close()
	h.settle("the end to be told", func() bool { return h.needs("s1") == "Session exited" })
	if got := h.order("Alpha", "Bravo", "Charlie"); got != "Alpha Charlie Bravo" {
		t.Errorf("with Alpha's session ended and Charlie locked the Cards are %q: %q", got, h.tt.Texts())
	}
	if facts := h.facts("Alpha"); !strings.Contains(facts, "Needs attention|Session exited") {
		t.Errorf("Alpha's Card says %s", facts)
	}

	// The gate opens and Alpha is looked at: the order they were made in.
	h.d.Apply(sandbox.Update{SandboxID: "s3", Status: &sandbox.Status{State: sandbox.StateGateOpen}})
	h.click("Alpha")
	h.settle("a frame", func() bool { return true })
	if got := h.order("Alpha", "Bravo", "Charlie"); got != "Alpha Bravo Charlie" || h.marks() != 0 {
		t.Errorf("with nothing left to say the Cards are %q, with %d marks", got, h.marks())
	}
	// The Shared Folders stay under the sandboxes.
	h.onDisk("research")
	h.settle("the Shared Folder", func() bool { return h.tt.HasText("research") })
	if got := h.order(sidebarSandboxes, "Charlie", sidebarSharedFolders, "research"); got != "Sandboxes Charlie Shared Folders research" {
		t.Errorf("the sidebar stands in the order %q", got)
	}
}

// The sidebar is two lists: the sandboxes' Cards, those that need their
// user first, whatever Shared Folder each is given; and under them the
// Shared Folders, in their order, each a row that shows its page. The
// arrows walk the rows in that order.
func TestTheSidebarListsTheSandboxesAndThenTheSharedFolders(t *testing.T) {
	alpha, bravo, charlie, delta := gated("s1", "Alpha"), gated("s2", "Bravo"), gated("s3", "Charlie"), gated("s4", "Delta")
	bravo.SharedFolder, charlie.SharedFolder, delta.SharedFolder = "research", "research", "docs"
	h := newHarness(t, []sandbox.Config{alpha, bravo, charlie, delta})
	h.tt.Resize(1280, 900)
	h.onDisk("old")
	rows := []string{sidebarSandboxes, "Alpha", "Bravo", "Charlie", "Delta", sidebarSharedFolders, "docs", "old", "research"}
	if got := h.order(rows...); got != strings.Join(rows, " ") {
		t.Fatalf("the sidebar stands in the order %q", got)
	}
	// A folder no sandbox is given has its row, to show its page; and
	// each row says to whoever rests the pointer on it who is given it.
	h.click("old")
	if !h.tt.HasText("No sandbox uses this Shared Folder. Select it in a sandbox's Setup.") {
		t.Errorf("the page of a folder no sandbox is given shows %q", h.tt.Texts())
	}
	if said := h.told("research") + h.told("old"); !strings.Contains(said, "Shared Folder research — used by Bravo, Charlie") || !strings.Contains(said, "Shared Folder old — unused") {
		t.Errorf("the folders' rows say %s", said)
	}
	// A folder's page names the sandboxes given it, with their states.
	h.click("research")
	page := strings.Join(h.tt.Texts(), "|")
	if !strings.Contains(page, "STOPPED|Bravo|STOPPED|Charlie") {
		t.Errorf("the page of a folder two sandboxes are given shows %s", page)
	}

	// A sandbox that needs its user comes first among the sandboxes,
	// whatever folder it is given, and the folders stand where they
	// stood.
	h.d.Apply(sandbox.Update{SandboxID: "s3", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockExitAddressMismatch}})
	h.tt.Frame()
	moved := []string{sidebarSandboxes, "Charlie", "Alpha", "Bravo", "Delta", sidebarSharedFolders, "docs", "old", "research"}
	if got := h.order(moved...); got != strings.Join(moved, " ") || h.marks() != 1 || !h.markedAfter("Charlie") {
		t.Fatalf("with Charlie's gate locked the sidebar stands in the order %q, with %d marks", got, h.marks())
	}

	// The arrows walk the rows in the order shown, the folders' among
	// them, and stop at the last.
	h.click("Alpha")
	for i, want := range []string{"s2", "s4", sharedFolderKey("docs"), sharedFolderKey("old"), sharedFolderKey("research"), sharedFolderKey("research")} {
		h.tt.Key(0, ui.KeyDown)
		h.tt.Frame()
		if h.d.selected.Peek() != want {
			t.Fatalf("Down, %d times: %q is chosen, want %q", i+1, h.d.selected.Peek(), want)
		}
	}

	// A sandbox given another folder, or none, stands where it stood:
	// the folders' rows follow what the sandboxes are given.
	h.d.configs[1].SharedFolder = "docs"
	h.d.configs[2].SharedFolder = ""
	h.d.touch()
	h.tt.Frame()
	again := []string{sidebarSandboxes, "Charlie", "Alpha", "Bravo", "Delta", sidebarSharedFolders, "docs", "old"}
	if got := h.order(again...); got != strings.Join(again, " ") || h.tt.HasText("research") {
		t.Errorf("after two sandboxes were given other folders the sidebar stands in the order %q: %q", got, h.tt.Texts())
	}
}

// A Card is a row of the sidebar: the arrows move through the
// Cards in the order shown, a letter goes to the Card whose name begins
// with it, and both choose what the page shows.
func TestCardsKeepTheSidebarsKeys(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Alpha"), gated("s2", "Bravo"), gated("s3", "Charlie")})
	h.tt.Resize(1280, 900)
	h.onDisk("research")
	h.d.Apply(sandbox.Update{SandboxID: "s3", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockNoInterface}})
	h.settle("the Shared Folder", func() bool { return h.tt.HasText("research") })
	if got := h.order("Alpha", "Bravo", "Charlie"); got != "Charlie Alpha Bravo" {
		t.Fatalf("the Cards are %q", got)
	}

	h.click("Alpha")
	if h.d.selected.Peek() != "s1" {
		t.Fatalf("a click on a Card chose %q", h.d.selected.Peek())
	}
	for _, step := range []struct {
		key  ui.Key
		want string
	}{
		{ui.KeyDown, "s2"}, {ui.KeyDown, sharedFolderKey("research")}, {ui.KeyUp, "s2"}, {ui.KeyUp, "s1"}, {ui.KeyUp, "s3"}, {ui.KeyUp, "s3"},
	} {
		h.tt.Key(0, step.key)
		h.tt.Frame()
		if h.d.selected.Peek() != step.want {
			t.Fatalf("an arrow chose %q, want %q", h.d.selected.Peek(), step.want)
		}
	}
	// A Card is chosen by a click on its mark and on the glyph of its
	// state too.
	h.click("Alpha")
	h.click("GATE LOCKED [No Interface]")
	if h.d.selected.Peek() != "s3" {
		t.Errorf("a click on the glyph of a Card's state chose %q", h.d.selected.Peek())
	}
	h.click("Alpha")
	h.click(attentionLabel)
	if h.d.selected.Peek() != "s3" {
		t.Errorf("a click on a Card's Attention mark chose %q", h.d.selected.Peek())
	}
	h.typeKey(0, ui.KeyB, "b")
	h.tt.Frame()
	if h.d.selected.Peek() != "s2" {
		t.Errorf("typing b chose %q, want Bravo", h.d.selected.Peek())
	}
}

// At the window's smallest size everything still has its place inside
// the window: the Header's controls, and sixteen Panes, four by four,
// each with all of its strip's controls, the browser's among them, and a
// terminal with room to work in.
func TestTheWindowAtItsSmallest(t *testing.T) {
	const width, height = MinWindowWidth, MinWindowHeight
	cfg := gated("s1", "A sandbox with quite a long name")
	h := newHarness(t, []sandbox.Config{cfg, gated("s2", "Scraper")})
	h.tt.Resize(width, height)
	v := h.d.view("s1")
	v.running = cfg
	h.runs("s1")
	h.d.Apply(sandbox.Update{SandboxID: "s2", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockExitAddressMismatch}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", MCPCall: &sandbox.MCPCall{Time: time.Now(), Server: "browser", FromAgent: true, Method: "tools/call"}})
	// The control of the MCP calls takes its place in the Header.
	h.tt.Frame()

	inside := func(what string) ui.Rect {
		t.Helper()
		box, ok := h.tt.Find(what)
		if !ok {
			t.Fatalf("at %dx%d the window does not show %q: %q", width, height, what, h.tt.Texts())
		}
		if box.X < 0 || box.Y < 0 || box.X+box.W > width || box.Y+box.H > height || box.W <= 0 || box.H <= 0 {
			t.Errorf("at %dx%d %q is at %+v, not inside the window", width, height, what, box)
		}
		return box
	}
	// The Header holds every control it has.
	for _, what := range []string{
		attentionLabel, "GATE LOCKED [Exit Address Mismatch]", "GATE OPEN [203.0.114.7]", "New Sandbox",
		"A sandbox with quite a long name", mcpCallsLabel, showBrowserLabel, "Stop", "Setup", "Clone", "Destroy",
	} {
		inside(what)
	}

	// Sixteen Panes: every one is inside the window with all of its
	// strip's controls, none of which gave way to the Pane's name, and
	// has a terminal with room to work in.
	h.fill()
	if len(v.panes) != 16 {
		t.Fatalf("filled, the page has %d Panes", len(v.panes))
	}
	const sandboxName = " of A sandbox with quite a long name"
	lead := inside("Pane 1" + sandboxName)
	for i, p := range v.panes {
		name := paneName(i)
		at := inside(name + sandboxName)
		if math.Abs(float64(at.W-lead.W)) > 1 || math.Abs(float64(at.H-lead.H)) > 1 {
			t.Errorf("at %dx%d %s is at %+v and Pane 1 at %+v, want sixteen of one size", width, height, name, at, lead)
		}
		for _, control := range []string{beside(i), below(i), "Close " + name} {
			box := inside(control)
			if box.W != glyphButtonSize || box.H != glyphButtonSize || box.X < at.X || box.X+box.W > at.X+at.W || box.Y < at.Y || box.Y+box.H > at.Y+stripHeight {
				t.Errorf("at %dx%d %q is at %+v, not whole in the strip of its Pane at %+v", width, height, control, box, at)
			}
		}
		if p.session == nil {
			t.Fatalf("%s shows no session", name)
		}
		if cols, rows := p.session.term.Size(); cols < 20 || rows < 3 {
			t.Errorf("at %dx%d the terminal of %s is %d columns by %d rows", width, height, name, cols, rows)
		}
	}
}

// A Hold is one switch of the network in a sandbox's Setup: off in a
// new sandbox, on when saved with one, and either's to change, with
// what it costs said behind its glyph. The Card of a sandbox whose
// gate is locked while its Hold lasts says so, in the app's own words.
func TestAHoldInTheSetup(t *testing.T) {
	fresh := gated("s1", "Research")
	if fresh.Gate.Hold || newDraft(fresh).hold.Peek() {
		t.Error("a new sandbox's gate keeps a Hold by default, or its form shows one")
	}
	cfg := fresh
	d := newDraft(cfg)
	if d.hold.Peek() {
		t.Error("the form of a sandbox without a Hold shows one")
	}
	d.hold.Set(true)
	back, errs := d.config(cfg)
	if len(errs) != 0 || !back.Gate.Hold || len(back.Validate()) != 0 {
		t.Fatalf("a form with a Hold makes %+v (%v, %v)", back.Gate, errs, back.Validate())
	}
	if again := newDraft(back); !again.hold.Peek() {
		t.Error("a sandbox whose gate keeps a Hold shows none")
	}

	h := newHarness(t, []sandbox.Config{cfg})
	texts := h.told("About Hold")
	for _, want := range []string{
		"locks 5 seconds after the last probe with an expected answer was sent and cuts connections",
		"about two seconds after an answer with three probe URLs",
		"survive up to 30 seconds from that probe",
		"Incoming data arrives, outbound sends wait",
		"new connections and DNS lookups are blocked",
		"TCP acknowledgments can expose a changed exit address",
		"An unexpected exit address or any other lock reason ends Hold immediately",
	} {
		if !strings.Contains(texts, want) {
			t.Errorf("what is said of a Hold lacks %q: %s", want, texts)
		}
	}
	h.park()
	h.click("Hold open connections when probes time out")
	saves := h.backend.saveCount()
	h.click("Save")
	h.settle("the config to be saved", func() bool { return h.backend.saveCount() == saves+1 })
	if got := h.backend.lastSaved()[0]; !got.Gate.Hold {
		t.Errorf("saved %+v", got.Gate)
	}
	// And off again.
	h.click("Hold open connections when probes time out")
	h.click("Save")
	h.settle("the config to be saved again", func() bool { return h.backend.saveCount() == saves+2 })
	if got := h.backend.lastSaved()[0]; got.Gate.Hold {
		t.Errorf("with the Hold switched off again, saved %+v", got.Gate)
	}

	h.d.Apply(sandbox.Update{SandboxID: "s1", Status: &sandbox.Status{State: sandbox.StateGateLocked, LockReason: sandbox.LockProbeUnanswered}})
	h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{LockReason: sandbox.LockProbeUnanswered, Held: true, Interface: "en0", InterfaceChange: 1}})
	h.tt.Frame()
	if facts := h.facts("Research"); !strings.Contains(facts, "State|GATE LOCKED [Probe Unanswered]|") || !strings.Contains(facts, "Hold|holding existing connections · outbound sends waiting · new connections blocked|Interface|en0") {
		t.Errorf("with its Hold lasting the Card says %s", facts)
	}
	h.d.Apply(sandbox.Update{SandboxID: "s1", Gate: &sandbox.GateTelemetry{LockReason: sandbox.LockProbeUnanswered, Interface: "en0", InterfaceChange: 1}})
	h.tt.Frame()
	if facts := h.facts("Research"); strings.Contains(facts, "Hold|") {
		t.Errorf("with its Hold over the Card says %s", facts)
	}
}

// The frames of a viewport take text, which the window gives only to
// what says that it does: what a key types, and what an input method
// composes, which shows in the page where the pointer was last pressed.
// Input reaches the stream in the order it came. Back and Forward stand
// before the Address Bar, and the keys that go back and forward in a
// history do the same while the frames have the keyboard.
func TestTheViewportTakesWhatIsTypedAndGoesBackAndForward(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.tt.Resize(1280, 900)
	home := viewport.BrowserTab{ID: "t1", Title: "Example Domain", Address: "https://example.com/"}
	h.backend.browse(home)
	h.d.view("s1").running = cfg
	h.runs("s1")
	h.ready("s1")
	vw := h.showBrowser()
	h.settle("the first frame", func() bool { return vw.bitmap.Peek() != nil && vw.stream != nil })
	stream := h.backend.opens()[0]
	h.settle("initial front", func() bool { return stream.sawInput("front") })
	since := func(what string, from, n int) []string {
		t.Helper()
		h.settle(what, func() bool { return len(stream.inputsSince(from)) >= n })
		return stream.inputsSince(from)
	}
	count := func() int { return len(stream.inputsSince(0)) }

	box, ok := h.vpTT.Find(viewportLabel)
	if !ok {
		t.Fatalf("no viewport in the Viewport window: %q", h.vpTT.Texts())
	}
	x, y := box.X+box.W/3, box.Y+box.H/4
	from := count()
	h.vpTT.ClickAt(ui.Point{X: x, Y: y})
	h.settle("the click to reach the stream", func() bool { return count() >= from+2 })
	if active, _ := h.vpTT.TextInputActive(); !active {
		t.Fatal("with the keyboard, the frames take no text: the window types none into them")
	}
	if caret, composes := h.vpTT.TextCaret(); !composes || math.Abs(float64(caret.X-x)) > 1 || math.Abs(float64(caret.Y-y)) > 1 {
		t.Errorf("an input method composes at %+v (%v), and the pointer was pressed at %v, %v", caret, composes, x, y)
	}

	// Keys that type: each comes as its key, which the stream has no
	// name for, and then as its text. All of it arrives, in order.
	from = count()
	typed := "the quick brown fox jumps over the lazy dog, " + strings.Repeat("again and ", 20)
	var want []string
	for _, r := range typed {
		h.vpTypeKey(0, ui.KeyA, string(r))
		want = append(want, "text "+string(r))
	}
	if got := since("what was typed to reach the stream", from, len(want)); !slices.Equal(got, want) {
		t.Fatalf("what was typed reached the stream as %q", got)
	}

	// What an input method composes, its end, and what it commits.
	from = count()
	h.vpTT.Compose("ni", 2)
	h.vpTT.Compose("ni hao", 6)
	h.vpTT.Compose("", 0)
	h.vpTT.Type("你好")
	want = []string{"compose ni 2", "compose ni hao 6", "compose  0", "text 你好"}
	if got := since("the composition to reach the stream", from, len(want)); !slices.Equal(got, want) {
		t.Fatalf("a composition reached the stream as %q, want %q", got, want)
	}

	// Back and Forward stand before the Address Bar, in its row.
	back, ok1 := h.vpTT.Find(backLabel)
	forward, ok2 := h.vpTT.Find(forwardLabel)
	field, ok3 := h.vpTT.Find(addressLabel)
	if !ok1 || !ok2 || !ok3 || back.X >= forward.X || forward.X+forward.W > field.X || back.Y < field.Y-field.H || back.Y+back.H > box.Y+1 {
		t.Fatalf("Back is at %+v, Forward at %+v, the Address Bar at %+v and the frames at %+v", back, forward, field, box)
	}
	from = count()
	h.vpClick(backLabel)
	h.vpClick(forwardLabel)
	want = []string{"back", "forward"}
	if got := since("Back and Forward to reach the stream", from, len(want)); !slices.Equal(got, want) {
		t.Fatalf("Back and Forward reached the stream as %q", got)
	}

	// The keys: mouse side buttons / swipe and Cmd+[ / Cmd+].
	from = count()
	h.vpTT.ClickAt(ui.Point{X: x, Y: y})
	h.settle("the click to reach the stream", func() bool { return count() >= from+2 })
	from = count()
	h.vpTT.Key(0, ui.KeyBack)
	h.vpTT.Key(0, ui.KeyForward)
	h.vpTT.Key(ui.Super, ui.KeyBracketLeft)
	h.vpTT.Key(ui.Super, ui.KeyBracketRight)
	h.vpTypeKey(0, ui.KeyBracketLeft, "[")
	want = []string{"back", "forward", "back", "forward", "text ["}
	if got := since("the keys of a history to reach the stream", from, len(want)); !slices.Equal(got, want) {
		t.Fatalf("the keys of a history reached the stream as %q, want %q", got, want)
	}

	// An address the Browser Tab was sent to is cleared once going back.
	h.vpReplace(addressLabel, "example.org/docs")
	h.vpTT.Key(0, ui.KeyEnter)
	h.settle("the address to reach the stream", func() bool { return stream.sawInput("navigate https://example.org/docs") })
	if vw.address.Peek() != "https://example.org/docs" {
		t.Fatalf("once sent, the Address Bar holds %q", vw.address.Peek())
	}
	h.vpClick(backLabel)
	h.backend.browse(home)
	h.settle("the Address Bar to hold what the browser lists", func() bool { return vw.address.Peek() == home.Address })

	// With the keyboard in the Address Bar, what is typed is the bar's.
	from = count()
	h.vpReplace(addressLabel, "example.net")
	if got := stream.inputsSince(from); len(got) != 0 {
		t.Errorf("what was typed into the Address Bar reached the page: %q", got)
	}
}

// The Edit menu's commands are the page's while the frames have focus, using
// the Viewport window's own clipboard. Close Browser Tab closes the one shown
// on the persistent BrowserConn, opening a blank tab first if it is the last.
func TestTheViewportTakesTheEditMenuAndClosesABrowserTab(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.tt.Resize(1280, 900)
	home := viewport.BrowserTab{ID: "t1", Title: "Example Domain", Address: "https://example.com/"}
	h.backend.browse(home)
	h.d.view("s1").running = cfg
	h.runs("s1")
	h.ready("s1")
	vw := h.showBrowser()
	h.settle("the first frame", func() bool { return vw.bitmap.Peek() != nil && vw.stream != nil && vw.address.Peek() == home.Address })
	stream := h.backend.opens()[0]
	h.settle("initial front", func() bool { return stream.sawInput("front") })
	count := func() int { return len(stream.inputsSince(0)) }
	does := func(command string, n int) []string {
		t.Helper()
		from := count()
		h.vpTT.Command(command)
		h.settle("the stream to get what "+command+" sends", func() bool { return count() >= from+n })
		h.settle("a frame", func() bool { return true })
		return stream.inputsSince(from)
	}
	selects := func(text string) {
		h.backend.mu.Lock()
		h.backend.selected = text
		h.backend.mu.Unlock()
	}
	box, ok := h.vpTT.Find(viewportLabel)
	if !ok {
		t.Fatalf("no viewport in the Viewport window: %q", h.vpTT.Texts())
	}
	from := count()
	h.vpTT.ClickAt(ui.Point{X: box.X + box.W/2, Y: box.Y + box.H/2})
	h.settle("the click to reach the stream", func() bool { return count() >= from+2 })

	for command, want := range map[string]string{"selectAll": "edit selectAll", "undo": "edit undo", "redo": "edit redo"} {
		if got := does(command, 1); !slices.Equal(got, []string{want}) {
			t.Errorf("%s reached the stream as %q", command, got)
		}
	}

	// Copy: writes to the Viewport window's own clipboard without touching main rev.
	h.vpTT.SetClipboard("what was there")
	selects("你好, page")
	if got := does("copy", 1); !slices.Equal(got, []string{"selection"}) {
		t.Errorf("Copy reached the stream as %q", got)
	}
	h.settle("the selection to be on the clipboard", func() bool { return h.vpTT.Clipboard() == "你好, page" })
	// Nothing selected: the clipboard keeps what it held, and nothing is cut.
	selects("")
	if got := does("cut", 1); !slices.Equal(got, []string{"selection"}) {
		t.Errorf("Cut with nothing selected reached the stream as %q", got)
	}
	if h.vpTT.Clipboard() != "你好, page" {
		t.Errorf("with nothing selected, the clipboard holds %q", h.vpTT.Clipboard())
	}
	// Cut: on the clipboard, and then cut in the page.
	selects("cut words")
	if got := does("cut", 2); !slices.Equal(got, []string{"selection", "edit cut"}) {
		t.Errorf("Cut reached the stream as %q", got)
	}
	h.settle("what was cut to be on the clipboard", func() bool { return h.vpTT.Clipboard() == "cut words" })

	// Paste types what the Viewport window's clipboard holds, and nothing when empty.
	h.vpTT.SetClipboard("a pass phrase, pasted")
	if got := does("paste", 1); !slices.Equal(got, []string{"text a pass phrase, pasted"}) {
		t.Errorf("Paste reached the stream as %q", got)
	}
	h.vpTT.SetClipboard("")
	from = count()
	h.vpTT.Command("paste")
	h.settle("a frame", func() bool { return true })
	if got := stream.inputsSince(from); len(got) != 0 {
		t.Errorf("Paste of an empty clipboard reached the stream as %q", got)
	}

	// With the keyboard in the Address Bar, the commands are the bar's.
	h.vpTT.SetClipboard("example.net")
	h.vpReplace(addressLabel, "")
	from = count()
	h.vpTT.Command("paste")
	h.settle("the Address Bar to take what was pasted", func() bool { return vw.address.Peek() == "example.net" })
	if got := stream.inputsSince(from); len(got) != 0 {
		t.Errorf("what was pasted into the Address Bar reached the page: %q", got)
	}
	h.vpTT.ClickAt(ui.Point{X: box.X + box.W/2, Y: box.Y + box.H/2})

	// Close Browser Tab stands after the Address Bar, in its row.
	closer, ok1 := h.vpTT.Find(closeTabLabel)
	field, ok2 := h.vpTT.Find(addressLabel)
	if !ok1 || !ok2 || closer.X < field.X+field.W || closer.Y < field.Y-field.H || closer.Y > field.Y+field.H {
		t.Fatalf("Close Browser Tab is at %+v and the Address Bar at %+v: %q", closer, field, h.vpTT.Texts())
	}
	docs := viewport.BrowserTab{ID: "t2", Title: "Docs", Address: "https://example.org/docs"}
	h.backend.browse(docs, home)
	h.settle("the strip of the Browser Tabs", func() bool { return h.vpTT.HasText("Docs") })
	fails := func(what *error, is bool) {
		h.backend.mu.Lock()
		defer h.backend.mu.Unlock()
		*what = nil
		if is {
			*what = errors.New("the browser does not answer")
		}
	}
	fails(&h.backend.closeErr, true)
	h.vpClick(closeTabLabel)
	h.settle("the failure to be said", func() bool {
		return h.vpTT.HasText("Could not close Browser Tab: the browser does not answer")
	})
	h.vpClick("Try Again")
	fails(&h.backend.closeErr, false)
	h.settle("the browser again", func() bool { _, ok := h.vpTT.Find(closeTabLabel); return ok })

	// Closed: the other Browser Tab is shown, and nothing is said of an error.
	h.vpClick(closeTabLabel)
	h.settle("the Browser Tab that is left to be shown", func() bool {
		opens := h.backend.opens()
		return len(opens) == 2 && opens[1].tab == "t2" && vw.address.Peek() == docs.Address
	})
	if !slices.Contains(h.backend.closedTabIDs(), "t1") {
		t.Errorf("BrowserConn was not asked to close t1: %q", h.backend.closedTabIDs())
	}
	h.settle("the strip to go", func() bool { return !h.vpTT.HasText("Example Domain") })
	if h.vpTT.HasText("Try Again") {
		t.Errorf("with one Browser Tab left the viewport shows %q", h.vpTT.Texts())
	}

	// The browser's last Browser Tab gives way to a blank one opened first.
	closedBefore := len(h.backend.closedTabIDs())
	fails(&h.backend.tabErr, true)
	h.vpClick(closeTabLabel)
	h.settle("the failure to be said", func() bool {
		return h.vpTT.HasText("Could not open Browser Tab: the browser does not answer")
	})
	if len(h.backend.closedTabIDs()) != closedBefore {
		t.Error("the browser's last Browser Tab was closed though the browser opened no other")
	}
	h.vpClick("Try Again")
	fails(&h.backend.tabErr, false)
	h.settle("the browser again", func() bool { _, ok := h.vpTT.Find(closeTabLabel); return ok })

	h.vpClick(closeTabLabel)
	h.settle("the blank Browser Tab to be shown in the last one's place", func() bool {
		opens := h.backend.opens()
		return len(opens) == 3 && opens[2].tab == "link2" && slices.Contains(h.backend.closedTabIDs(), "t2") && !h.vpTT.HasText("Docs")
	})
	if got := h.backend.linksOpened(); !slices.Equal(got, []string{"s1 " + blankAddress, "s1 " + blankAddress}) {
		t.Errorf("the browser was asked for %q", got)
	}
	h.settle("the Address Bar to have the keyboard", func() bool { return !vw.toBar && vw.closingTab == "" })
	h.settle("a frame", func() bool { return true })
	if active, _ := h.vpTT.TextInputActive(); !active || vw.address.Peek() != "" {
		t.Errorf("in the last Browser Tab's place the Address Bar holds %q, and the window takes text: %v", vw.address.Peek(), active)
	}
	closes := 0
	for _, id := range h.backend.closedTabIDs() {
		if id == "t2" {
			closes++
		}
	}
	h.backend.mu.Lock()
	left := append([]viewport.BrowserTab(nil), h.backend.browserTabs...)
	h.backend.mu.Unlock()
	if closes != 1 || len(left) != 1 || left[0].ID != "link2" {
		t.Errorf("the last Browser Tab was asked to close %d times, and the browser lists %+v", closes, left)
	}
	if _, ok := h.vpTT.Find(closeTabLabel); !ok || h.vpTT.HasText("Try Again") {
		t.Errorf("with a blank Browser Tab in the last one's place the viewport shows %q", h.vpTT.Texts())
	}
}

// New Browser Tab, after the Address Bar, opens a blank Browser Tab on the
// persistent BrowserConn, with keyboard focus in the emptied Address Bar.
func TestANewBrowserTabIsBlankAndAsksWhereToGo(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.tt.Resize(1280, 900)
	home := viewport.BrowserTab{ID: "t1", Title: "Example Domain", Address: "https://example.com/"}
	h.backend.browse(home)
	h.d.view("s1").running = cfg
	h.runs("s1")
	h.ready("s1")
	vw := h.showBrowser()
	h.settle("the first frame", func() bool { return vw.bitmap.Peek() != nil && vw.stream != nil && vw.address.Peek() == home.Address })

	adder, ok1 := h.vpTT.Find(newTabLabel)
	field, ok2 := h.vpTT.Find(addressLabel)
	if !ok1 || !ok2 || adder.X < field.X+field.W || adder.Y < field.Y-field.H || adder.Y > field.Y+field.H {
		t.Fatalf("New Browser Tab is at %+v and the Address Bar at %+v: %q", adder, field, h.vpTT.Texts())
	}
	h.vpClick(newTabLabel)
	h.settle("the blank Browser Tab to be shown", func() bool {
		opens := h.backend.opens()
		return len(opens) == 2 && opens[1].tab == "link1" && h.vpTT.HasText("Sign in")
	})
	if got := h.backend.linksOpened(); !slices.Equal(got, []string{"s1 " + blankAddress}) {
		t.Fatalf("the browser was asked for %q", got)
	}
	h.settle("the Address Bar to have the keyboard", func() bool { return !vw.toBar })
	h.settle("a frame", func() bool { return true })
	if active, _ := h.vpTT.TextInputActive(); !active || vw.address.Peek() != "" {
		t.Fatalf("with a new Browser Tab the Address Bar holds %q, and the window takes text: %v", vw.address.Peek(), active)
	}
	h.vpTT.Type("example.org/docs")
	h.vpTT.Key(0, ui.KeyEnter)
	blank := h.backend.opens()[1]
	h.settle("the new Browser Tab to be sent where was typed", func() bool { return blank.sawInput("navigate https://example.org/docs") })
	if first := h.backend.opens()[0]; first.sawInput("navigate https://example.org/docs") || first.sawInput("text example.org/docs") {
		t.Errorf("the Browser Tab that was shown before got %q", first.inputsSince(0))
	}
	if _, ok := h.vpTT.Find(closeTabLabel); !ok {
		t.Errorf("with two Browser Tabs the viewport shows %q", h.vpTT.Texts())
	}
}

func init() {
	activeFrameInterval = 0
	inactiveFrameInterval = 0
	resizeDebounce = 5 * time.Millisecond
	copiedFor = 150 * time.Millisecond
}

// Over the standalone Viewport stands the Address Bar and, once the browser
// has more than one Browser Tab, the event-driven tab strip. Each tab keeps
// its place in the strip, and one that closes gives way to another.
func TestTheViewportHasAnAddressBarAndBrowserTabs(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.tt.Resize(1280, 900)
	home := viewport.BrowserTab{ID: "t1", Title: "Example Domain", Address: "https://example.com/"}
	h.backend.browse(home)
	h.d.view("s1").running = cfg
	h.runs("s1")
	h.ready("s1")
	vw := h.showBrowser()
	h.settle("the Address Bar to hold the address of the Browser Tab shown", func() bool { return vw.address.Peek() == home.Address && vw.bitmap.Peek() != nil })
	field, ok1 := h.vpTT.Find(addressLabel)
	frames, ok2 := h.vpTT.Find(viewportLabel)
	if !ok1 || !ok2 || field.Y >= frames.Y || field.Y+field.H > frames.Y+1 {
		t.Fatalf("the Address Bar is at %+v and the frames at %+v: %q", field, frames, h.vpTT.Texts())
	}
	// One Browser Tab needs no strip, and no polling occurs while tabs are idle.
	if h.vpTT.HasText("Example Domain") {
		t.Errorf("with one Browser Tab the viewport shows a strip: %q", h.vpTT.Texts())
	}
	if len(h.backend.openedBrowsers()) != 1 || h.backend.timesListed() != 1 {
		t.Fatalf("browsers=%d listed=%d, want 1 and 1 (event-driven, no polling)", len(h.backend.openedBrowsers()), h.backend.timesListed())
	}
	first := h.backend.opens()[0]
	if first.tab != "t1" {
		t.Fatalf("the first stream shows the Browser Tab %q", first.tab)
	}

	// Typing in the Address Bar is preserved across incoming Browser Tab updates.
	h.vpReplace(addressLabel, "example.org/docs")
	listed := h.backend.timesListed()
	h.backend.browse(home)
	h.settle("the Browser Tab update while typing", func() bool { return h.backend.timesListed() >= listed+1 })
	if vw.address.Peek() != "example.org/docs" {
		t.Fatalf("while it was typed the Address Bar came to hold %q", vw.address.Peek())
	}
	h.vpTT.Key(0, ui.KeyEnter)
	h.settle("the address to reach the stream", func() bool { return first.sawInput("navigate https://example.org/docs") })
	h.vpTT.Type("typed in the page")
	h.settle("what is typed after an address was sent to reach the page", func() bool { return first.sawInput("text typed in the page") })
	if vw.address.Peek() != "https://example.org/docs" {
		t.Errorf("once sent, the Address Bar holds %q", vw.address.Peek())
	}

	// Two tabs: strip shows both, truncating long titles, preserving slot order.
	long := strings.Repeat("A very long title ", 4)
	docs := viewport.BrowserTab{ID: "t2", Title: long, Address: "https://example.org/reference"}
	home.Title, home.Address = "Docs", "https://example.org/docs"
	h.backend.browse(docs, home)
	cut := string([]rune(long)[:tabTitle]) + "…"
	h.settle("the strip of the Browser Tabs", func() bool { return h.vpTT.HasText("Docs") && h.vpTT.HasText(cut) })
	if h.vpTT.HasText(long) {
		t.Errorf("a long title is shown whole: %q", h.vpTT.Texts())
	}
	one, _ := h.vpTT.Find("Docs")
	two, _ := h.vpTT.Find(cut)
	field, _ = h.vpTT.Find(addressLabel)
	if one.X >= two.X || one.Y >= field.Y {
		t.Errorf("the Browser Tab that was there first is at %+v, the new one at %+v and the Address Bar at %+v", one, two, field)
	}
	if len(h.backend.opens()) != 1 || vw.address.Peek() != "https://example.org/docs" {
		t.Fatalf("a second Browser Tab opened %d streams, and the Address Bar holds %q", len(h.backend.opens()), vw.address.Peek())
	}

	// Choosing the second tab closes the first stream and fronts the second.
	h.vpClick(cut)
	h.settle("the stream of the Browser Tab that was chosen", func() bool {
		opens := h.backend.opens()
		return len(opens) == 2 && opens[1].tab == "t2" && vw.address.Peek() == docs.Address
	})
	select {
	case <-first.closed:
	case <-time.After(2 * time.Second):
		t.Error("the stream of the Browser Tab that is no longer shown stays open")
	}
	second := h.backend.opens()[1]
	h.settle("second tab fronted and streaming", func() bool { return second.sawInput("front") && second.timesAsked() >= 3 })
	// Places in the strip stay stable even when the browser reorders them.
	listed = h.backend.timesListed()
	h.backend.browse(home, docs)
	h.settle("reordered snapshot delivered", func() bool { return h.backend.timesListed() >= listed+1 })
	one, _ = h.vpTT.Find("Docs")
	two, _ = h.vpTT.Find(cut)
	if one.X >= two.X {
		t.Errorf("the Browser Tabs changed places: %+v and %+v", one, two)
	}
	// Still the exact same single persistent BrowserConn!
	if len(h.backend.openedBrowsers()) != 1 {
		t.Errorf("expected 1 persistent browser connection, got %d", len(h.backend.openedBrowsers()))
	}

	// Active tab closes in browser: falls back to remaining tab with no error.
	h.backend.browse(home)
	second.Close()
	h.settle("the stream of the Browser Tab that is left", func() bool {
		opens := h.backend.opens()
		return len(opens) == 3 && opens[2].tab == "t1" && vw.address.Peek() == home.Address
	})
	if h.vpTT.HasText("Try Again") || h.vpTT.HasText(cut) || h.vpTT.HasText("Docs") {
		t.Errorf("with one Browser Tab left the viewport shows %q", h.vpTT.Texts())
	}

	// Last tab's stream ends: reports error, Try Again reopens the browser's first tab.
	h.backend.opens()[2].Close()
	h.settle("the end of the stream to be said", func() bool { return h.vpTT.HasText("Try Again") && h.vpTT.HasText("Viewport Stream ended: closed") })
	h.vpClick("Try Again")
	h.settle("a stream of the browser's first Browser Tab", func() bool {
		opens := h.backend.opens()
		return len(opens) == 4 && opens[3].tab == "t1"
	})
}

// A way out may be said to answer names with stand-in addresses: each
// row has a switch of its own for it, which the form keeps with the row
// and saves with it, whatever the row expects of the exit address. What
// it means is explained by the glyph beside it.
func TestAWayOutMayAnswerNamesWithStandInAddresses(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.AllowedInterfaces = []sandbox.AllowedInterface{
		{Name: "utun4", AnyExitAddressButPhysical: true, StandInAddresses: true},
		{Name: "en0", ExpectedExitAddresses: []string{"203.0.114.7"}},
	}
	rows := newDraft(cfg)
	if !rows.interfaces.Peek()[0].standIns.Peek() || rows.interfaces.Peek()[1].standIns.Peek() {
		t.Fatalf("the rows say %v and %v of stand-in addresses", rows.interfaces.Peek()[0].standIns.Peek(), rows.interfaces.Peek()[1].standIns.Peek())
	}
	if back, errs := rows.config(cfg); len(errs) != 0 || !reflect.DeepEqual(back.AllowedInterfaces, cfg.AllowedInterfaces) || len(back.Validate()) != 0 {
		t.Fatalf("the form gives back %+v (%v, %v)", back.AllowedInterfaces, errs, back.Validate())
	}
	// A row nothing was chosen in is no Interface, switch or no switch.
	fresh := newDraft(sandbox.NewConfig("s9", "Fresh"))
	fresh.interfaces.Peek()[0].standIns.Set(true)
	if back, _ := fresh.config(sandbox.NewConfig("s9", "Fresh")); len(back.AllowedInterfaces) != 0 {
		t.Errorf("an empty row with the switch on was read as the Interface %+v", back.AllowedInterfaces)
	}

	h := newHarness(t, []sandbox.Config{cfg})
	v := h.d.view("s1")
	const first, second = standInsAbout + " for Interface 1", standInsAbout + " for Interface 2"
	if h.count(standInsLabel) != 2 {
		t.Fatalf("two ways out show %d switches for stand-in addresses: %q", h.count(standInsLabel), h.tt.Texts())
	}
	// Each row's switch is its own.
	h.click(second)
	if !v.draft.interfaces.Peek()[0].standIns.Peek() || !v.draft.interfaces.Peek()[1].standIns.Peek() {
		t.Fatalf("after the second row's switch was clicked the rows say %v and %v", v.draft.interfaces.Peek()[0].standIns.Peek(), v.draft.interfaces.Peek()[1].standIns.Peek())
	}
	h.click(first)
	if v.draft.interfaces.Peek()[0].standIns.Peek() || !v.draft.interfaces.Peek()[1].standIns.Peek() {
		t.Fatalf("after the first row's switch was clicked the rows say %v and %v", v.draft.interfaces.Peek()[0].standIns.Peek(), v.draft.interfaces.Peek()[1].standIns.Peek())
	}
	// A row keeps it when it is moved, and when what it expects changes.
	h.click("Move Interface 2 up")
	h.choose("Expected exit address for Interface 1", expectations, expectAny)
	h.click("Save")
	h.settle("the save", func() bool { return len(h.backend.lastSaved()) == 1 })
	got := h.backend.lastSaved()[0].AllowedInterfaces
	if len(got) != 2 || got[0].Name != "en0" || !got[0].StandInAddresses || !got[0].AnyExitAddress || got[1].Name != "utun4" || got[1].StandInAddresses || !got[1].AnyExitAddressButPhysical {
		t.Fatalf("saved %+v", got)
	}

	help := h.told("About " + first)
	for _, want := range []string{
		"198.18.0.0/15",
		"normally reach only public addresses",
		"only while using this Interface",
		"tunnel routes by hostname",
		"names mapped to this Mac or your LAN can reach them",
		"This Mac’s own address in the range stays blocked",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("what is said of stand-in addresses lacks %q: %s", want, help)
		}
	}
}

// dragDivider drags the divider at a point to another, as a pointer
// does, and calls each after every frame of the drag.
func (h *harness) dragDivider(fromX, fromY, toX, toY float32, each func()) {
	h.t.Helper()
	h.tt.Press(ui.Point{X: fromX, Y: fromY}, 0)
	h.tt.Frame()
	for _, f := range []float32{0.1, 0.3, 0.5, 0.7, 0.9, 1} {
		h.tt.MoveTo(ui.Point{X: fromX+(toX-fromX)*f, Y: fromY+(toY-fromY)*f})
		h.tt.Frame()
		each()
	}
	h.tt.Release(ui.Point{X: toX, Y: toY})
	h.tt.Frame()
	each()
}

// The sidebar's edge stays right of the window's controls, which sit over
// the sidebar, as far from the last of them as the first is from the
// window's edge, and the sidebar takes a fifth of the window's width at
// most: wherever its divider is dragged, and when the window is made
// narrower.
func TestTheSidebarKeepsItsBounds(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	// The window's controls as macOS has them: the first 7 from the
	// window's edge, the last ending at 61. The sidebar's edge is 7 right
	// of that.
	const controls, controlsLeft, least = 61, 7, 68
	h.tt.Resize(1280, 900)
	h.tt.SetTitleBar(ui.TitleBar{Left: controls, ControlsLeft: controlsLeft, Height: 28, Bottom: 52})
	h.tt.Frame()

	// edge is where the sidebar ends, as the window lays it out: where
	// the page begins.
	edge := func() float32 {
		t.Helper()
		page, ok := h.tt.Find("Start")
		divider, ok2 := h.tt.Find("Divider")
		if !ok || !ok2 {
			t.Fatalf("no page beside the sidebar: %q", h.tt.Texts())
		}
		if divider.X > page.X {
			t.Fatalf("the divider is at %v, right of the page's Start at %v", divider.X, page.X)
		}
		return divider.X
	}
	window := float32(1280)
	within := func() {
		t.Helper()
		if at := edge(); at < least || at > window*sidebarShare || at != h.d.sidebarWidth.Peek() {
			t.Fatalf("the sidebar ends at %v and is kept as %v wide, in a window %v wide whose controls end at %v", at, h.d.sidebarWidth.Peek(), window, float32(controls))
		}
	}
	if edge() != sidebarWidth {
		t.Fatalf("the sidebar ends at %v in a window 1280 wide, want %v", edge(), float32(sidebarWidth))
	}

	// Dragged all the way left, it stops as far right of the window's
	// controls as they begin from the window's edge.
	h.dragDivider(edge(), 400, 2, 400, within)
	if edge() != least {
		t.Errorf("dragged to the window's left edge, the sidebar ends at %v, want %v: the %v of the window's controls and the %v before them", edge(), float32(least), float32(controls), float32(least-controls))
	}
	for _, tc := range []struct {
		bar  ui.TitleBar
		want float32
	}{
		{ui.TitleBar{}, 0},
		{ui.TitleBar{Left: 61, ControlsLeft: 7}, 68},
		{ui.TitleBar{Left: 54}, 54},
		{ui.TitleBar{Left: 40}, 40},
		{ui.TitleBar{Left: 78, ControlsLeft: 24}, 102},
	} {
		if got := sidebarLeast(tc.bar); got != tc.want {
			t.Errorf("under title bar %+v the sidebar is %v wide at the least, want %v", tc.bar, got, tc.want)
		}
	}
	// Dragged all the way right, at a fifth of the window.
	h.dragDivider(edge(), 400, 1200, 400, within)
	if edge() != 1280*sidebarShare {
		t.Errorf("dragged to the window's right edge, the sidebar ends at %v, want a fifth of 1280", edge())
	}
	// A narrower window presses it to its fifth, and a wider one after
	// that leaves it there.
	window = 900
	h.tt.Resize(900, 600)
	h.tt.Frame()
	within()
	if edge() != 180 {
		t.Errorf("in a window 900 wide the sidebar ends at %v, want 180", edge())
	}
	window = 1280
	h.tt.Resize(1280, 900)
	h.tt.Frame()
	within()
	if edge() != 180 {
		t.Errorf("after the window was 900 wide the sidebar ends at %v, want the 180 it was pressed to", edge())
	}
	// In full screen the window has no controls: the sidebar keeps the
	// room a divider leaves either side of itself.
	h.tt.SetTitleBar(ui.TitleBar{})
	h.tt.Frame()
	h.dragDivider(edge(), 400, 2, 400, func() {})
	if at := edge(); at <= 0 || at >= controls {
		t.Errorf("with no window controls, dragged to the left edge, the sidebar ends at %v", at)
	}
}

type blockedConfigStore struct {
	fakeBackend
	startedSave chan struct{}
	finishSave  chan struct{}
	first       sync.Once
}

func (b *blockedConfigStore) Save(configs []sandbox.Config) error {
	b.first.Do(func() {
		close(b.startedSave)
		<-b.finishSave
	})
	return b.fakeBackend.Save(configs)
}

func TestCloseFlushesTheLatestConfigWhileAnEarlierSaveIsBusy(t *testing.T) {
	b := &blockedConfigStore{startedSave: make(chan struct{}), finishSave: make(chan struct{})}
	cfg := gated("s1", "First")
	cfg.HostTools.Applications = []string{"First.app"}
	d := New(b, []sandbox.Config{cfg}, func(func()) {}, nil)
	d.save()
	<-b.startedSave
	d.configs[0].Name = "Second"
	d.save()
	d.configs[0].Name = "Last"
	d.configs[0].HostTools.Applications[0] = "Last.app"
	d.save()
	close(b.finishSave)
	d.Close()
	if len(b.saved) != 2 || b.saved[0][0].Name != "First" || b.saved[0][0].HostTools.Applications[0] != "First.app" ||
		b.saved[1][0].Name != "Last" || b.saved[1][0].HostTools.Applications[0] != "Last.app" {
		t.Errorf("saved snapshots: %+v", b.saved)
	}
}

// Each sandbox Setup and each dynamic row owns its own widget identity:
// undo in one sandbox's Name field does not pull back what was typed in
// another's, and removing a Host Condition row does not hand its undo
// history to the row that moves into its slot.
func TestUndoDoesNotCrossSandboxes(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Writer")})
	h.click("Name")
	h.tt.Key(ui.Cmd, ui.KeyA)
	h.tt.Type("Alpha")
	h.tt.Frame()
	if got := h.d.view("s1").draft.name.Peek(); got != "Alpha" {
		t.Fatalf("first sandbox draft name = %q, want Alpha", got)
	}
	h.click("Writer")
	h.tt.Frame()
	h.click("Name")
	h.tt.Key(ui.Cmd, ui.KeyZ)
	h.tt.Frame()
	h.tt.Frame()
	if got := h.d.view("s2").draft.name.Peek(); got != "Writer" {
		t.Errorf("undo in second sandbox's Name field changed its draft name to %q", got)
	}

	// Host Condition rows keep stable keys across deletion while keeping
	// 1-based accessible labels.
	h.click("Add Host Condition")
	h.click("Add Host Condition")
	h.click("Host Condition 1")
	h.tt.Key(ui.Cmd, ui.KeyA)
	h.tt.Type("first-condition")
	h.tt.Frame()
	h.click("Host Condition 2")
	h.tt.Key(ui.Cmd, ui.KeyA)
	h.tt.Type("second-condition")
	h.tt.Frame()
	h.click("Remove Host Condition 1")
	h.tt.Frame()
	h.click("Host Condition 1")
	h.tt.Key(ui.Cmd, ui.KeyZ)
	h.tt.Frame()
	h.tt.Frame()
	conds := h.d.view("s2").draft.conditions.Peek()
	if len(conds) != 1 || conds[0].value.Peek() == "first-condition" {
		t.Errorf("after removing row 1 and undoing in the remaining row, conditions = %+v", conds)
	}
}

// Probe URLs are split only by line breaks, so commas inside query
// parameters stay intact.
func TestLinesKeepsCommasInURLs(t *testing.T) {
	got := lines("https://probe.example.com/ip?fields=a,b\nhttps://other.example.com/ip?x=1,2\r\n")
	want := []string{"https://probe.example.com/ip?fields=a,b", "https://other.example.com/ip?x=1,2"}
	if !slices.Equal(got, want) {
		t.Errorf("lines = %q, want %q", got, want)
	}
}

// Cloning a sandbox with a near-maximum or multibyte name keeps the
// clone's name within the 64-rune limit so validation accepts it.
func TestCloneOfLongNameStaysValid(t *testing.T) {
	for _, base := range []string{strings.Repeat("n", 62), strings.Repeat("é", 64)} {
		h := newHarness(t, []sandbox.Config{gated("s1", base)})
		for range 3 {
			h.d.clone("s1")
			cloned := h.d.configs[len(h.d.configs)-1]
			if errs := cloned.Validate(); len(errs) > 0 {
				t.Errorf("clone %q of %q is invalid: %v", cloned.Name, base, errs)
			}
		}
	}
}

// Creating a new Shared Folder refuses a name that already exists and
// directs the user to pick it from the list instead.
func TestNewSharedFolderRefusesExistingName(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Builds")})
	h.onDisk("notes")
	saves := h.backend.saveCount()

	h.choose(sharedFolderChoice, []string{sharedFolderNone, "notes", sharedFolderNew}, sharedFolderNew)
	h.replace(newSharedFolderName, " notes ")
	h.click("Save")
	h.tt.Frame()
	if h.backend.saveCount() != saves {
		t.Fatalf("saved a new Shared Folder using an existing name: %+v", h.backend.lastSaved())
	}
	if !h.tt.HasText("already exists") {
		t.Errorf("Setup does not explain that the Shared Folder already exists: %q", h.tt.Texts())
	}
}

// The Destroy confirmation dialog stays bound to the sandbox that asked
// for it even if the selected sandbox changes before Destroy is clicked.
func TestDestroyAlertTargetsOriginalSandboxAfterSelectionChanges(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research"), gated("s2", "Writer")})
	h.click("Destroy")
	h.settle("the question", func() bool { return h.tt.HasText("Destroy “Research”?") })

	// Change selection before confirming the dialog.
	h.d.selected.Set("s2")
	h.tt.Frame()
	if !h.tt.HasText("Destroy “Research”?") {
		t.Fatalf("after changing selection, alert says %q", h.tt.Texts())
	}
	h.click("Destroy")
	h.settle("the original sandbox to be destroyed", func() bool { return len(h.d.configs) == 1 })
	if h.d.configs[0].ID != "s2" || h.d.configs[0].Name != "Writer" {
		t.Errorf("wrong sandbox survived: %+v", h.d.configs)
	}
}

// Listing /Applications runs off the UI thread so a slow filesystem scan
// does not stall View frames.
func TestApplicationsLoadsOffTheUIThread(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once

	cfg := gated("s1", "Research")
	cfg.SharedFolder = "research"

	h := newHarness(t, []sandbox.Config{cfg})
	h.backend.mu.Lock()
	h.backend.applications = []string{"Blender.app"}
	h.backend.appsPause = func() {
		once.Do(func() {
			close(entered)
			<-release
		})
	}
	h.backend.mu.Unlock()
	h.d.view("s1").draft.hostTools.Set(true)

	// Building a frame must return immediately even while Applications() blocks.
	frameDone := make(chan struct{})
	go func() {
		h.tt.Frame()
		close(frameDone)
	}()
	select {
	case <-frameDone:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("View blocked waiting for Backend.Applications()")
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("Backend.Applications() was not called off-thread")
	}

	close(release)
	h.settle("applications to load", func() bool {
		_, ok := h.tt.Find("Add Allowed Application")
		return ok
	})
}

// Clicking Stop while a restart's preliminary Stop is still running cancels
// the pending restart so Backend.Start never runs afterwards and the sandbox
// stays stopped.
func TestStopCancelsPendingRestartBeforeStartRuns(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.click("Start")
	h.settle("first start", func() bool {
		h.backend.mu.Lock()
		defer h.backend.mu.Unlock()
		return len(h.backend.started) == 1
	})
	h.runs("s1")

	// Show Setup and change a setting so Check triggers a restart (Stop -> Start).
	h.click("Setup")
	h.tt.Frame()
	h.d.view("s1").draft.hold.Set(true)

	stopEntered := make(chan struct{})
	releaseStop := make(chan struct{})
	var pauseOnce sync.Once
	h.backend.mu.Lock()
	h.backend.stopPause = func() {
		pauseOnce.Do(func() {
			close(stopEntered)
			<-releaseStop
		})
	}
	h.backend.mu.Unlock()

	h.click("Check")
	select {
	case <-stopEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("restart did not enter preliminary Stop")
	}

	// Click Stop while the restart is still blocked in its preliminary Stop.
	h.tt.Frame()
	h.click("Stop")
	close(releaseStop)

	v := h.d.view("s1")
	h.settle("stop to complete", func() bool { return !v.busy && !v.stopping })
	h.backend.mu.Lock()
	starts := len(h.backend.started)
	h.backend.mu.Unlock()
	if starts != 1 {
		t.Fatalf("Backend.Start called %d times after Stop canceled restart, want 1", starts)
	}
	if v.status.State != sandbox.StateStopped {
		t.Fatalf("status after Stop = %+v, want StateStopped", v.status)
	}
}

// When Stop fails to remove containers, the dashboard preserves StateError,
// keeps Stop available for retry, refuses to proceed to RemoveHome during
// Destroy, and recovers once a retry of Stop succeeds.
func TestStopErrorPreservesErrorAllowsRetryAndBlocksDestroy(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.runs("s1")

	h.backend.mu.Lock()
	h.backend.stopErr = errors.New("docker rm failed")
	h.backend.mu.Unlock()

	h.click("Stop")
	v := h.d.view("s1")
	h.settle("failed stop", func() bool { return !v.busy && !v.stopping })
	if v.status.State != sandbox.StateError || !strings.Contains(v.status.Error, "docker rm failed") {
		t.Fatalf("status after failed Stop = %+v, want StateError with docker rm failed", v.status)
	}
	if !v.stopFailed {
		t.Fatal("stopFailed was not set after Stop error")
	}
	if _, hasStop := h.tt.Find("Stop"); !hasStop {
		t.Fatal("Stop button disappeared after failed Stop; user cannot retry")
	}

	// Destroy while Stop still fails must NOT call RemoveHome or forget the sandbox.
	h.click("Destroy")
	h.settle("destroy dialog", func() bool { return h.tt.HasText("Destroy “Research”?") })
	h.click("Destroy")
	h.settle("failed destroy", func() bool { return !v.busy && !v.stopping })
	if len(h.d.configs) != 1 {
		t.Fatalf("sandbox was forgotten despite Stop failing: %+v", h.d.configs)
	}
	h.backend.mu.Lock()
	did := slices.Clone(h.backend.did)
	h.backend.mu.Unlock()
	for _, action := range did {
		if strings.HasPrefix(action, "remove-home") {
			t.Fatalf("RemoveHome ran despite failed Stop: %v", did)
		}
	}

	// Clearing stopErr and retrying Stop succeeds and restores Start.
	h.backend.mu.Lock()
	h.backend.stopErr = nil
	h.backend.mu.Unlock()
	h.click("Stop")
	h.settle("retry stop", func() bool { return !v.busy && !v.stopping && v.status.State == sandbox.StateStopped })
	if v.stopFailed {
		t.Fatal("stopFailed stayed true after retry Stop succeeded")
	}
	if _, hasStart := h.tt.Find("Start"); !hasStart {
		t.Fatal("Start button did not reappear after retry Stop succeeded")
	}
}

// ConfigProblem prevents creating, cloning, or starting sandboxes, and a
// failed Save prevents Start from creating an unrecorded Home volume.
func TestConfigProblemAndSaveFailurePreventStrandedStart(t *testing.T) {
	cfg := gated("s1", "Research")
	h := newHarness(t, []sandbox.Config{cfg})
	h.backend.runtime.ConfigProblem = "The saved sandboxes could not be read: corrupt json"
	h.d.NotifyRuntimeChange()
	h.tt.Frame()

	// Create and Clone are no-ops under ConfigProblem.
	h.d.create()
	h.d.clone("s1")
	if len(h.d.configs) != 1 {
		t.Fatalf("create/clone added configs under ConfigProblem: %+v", h.d.configs)
	}
	h.d.run("s1")
	h.tt.Frame()
	if h.d.view("s1").status.State != sandbox.StateError || !strings.Contains(h.d.view("s1").status.Error, "corrupt json") {
		t.Fatalf("run under ConfigProblem gave status %+v", h.d.view("s1").status)
	}
	h.backend.mu.Lock()
	starts := len(h.backend.started)
	h.backend.mu.Unlock()
	if starts != 0 {
		t.Fatalf("Backend.Start called %d times under ConfigProblem, want 0", starts)
	}

	// Without ConfigProblem, if Save fails, Start must wait for Save and abort
	// without calling Backend.Start.
	h.backend.runtime.ConfigProblem = ""
	h.backend.mu.Lock()
	h.backend.saveErr = errors.New("disk full")
	h.backend.mu.Unlock()
	h.d.NotifyRuntimeChange()
	h.tt.Frame()

	h.click("Start")
	v := h.d.view("s1")
	h.settle("start aborted by save failure", func() bool { return !v.busy && v.status.State == sandbox.StateError })
	if !strings.Contains(v.status.Error, "disk full") {
		t.Fatalf("status after failed Save = %+v, want disk full", v.status)
	}
	h.backend.mu.Lock()
	starts = len(h.backend.started)
	h.backend.mu.Unlock()
	if starts != 0 {
		t.Fatalf("Backend.Start ran %d times despite Save failing, want 0", starts)
	}
}

// ShowSharedFolder failure surfaces in the Shared Folder page's error banner.
func TestShowSharedFolderErrorShowsBanner(t *testing.T) {
	cfg := gated("s1", "Research")
	cfg.SharedFolder = "work"
	h := newHarness(t, []sandbox.Config{cfg})
	h.backend.mu.Lock()
	h.backend.folders = []string{"work"}
	h.backend.showErr = errors.New("Finder unavailable")
	h.backend.mu.Unlock()
	h.d.listSharedFolders()
	h.settle("shared folder listed", func() bool { return slices.Contains(h.d.folders, "work") })

	h.click("work")
	h.click("Show in Finder")
	h.settle("reveal error banner shown", func() bool {
		return h.tt.HasText("The Shared Folder could not be shown in Finder: Finder unavailable")
	})
}

// Right-clicking a Pane's terminal offers the same Pane management actions as
// its strip, without inspecting terminal output.
func TestTerminalContextMenuPaneActions(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.runs("s1")
	v := h.d.view("s1")

	termBox, ok := h.tt.Find("Terminal")
	if !ok {
		t.Fatal("no Terminal box found")
	}
	center := ui.Point{X: termBox.X + termBox.W/2, Y: termBox.Y + termBox.H/2}

	// Single Pane with no Agent Session: Add Pane Beside/Below enabled, no Hide,
	// Close Pane disabled.
	h.tt.RightClickAt(center)
	items := h.tt.Menu()
	if !slices.Contains(items, addPaneBesideLabel) || !slices.Contains(items, addPaneBelowLabel) || !slices.Contains(items, closePaneLabel) {
		t.Fatalf("terminal context menu missing pane items: %v", items)
	}
	if slices.Contains(items, hideLabel) {
		t.Fatalf("terminal context menu unexpectedly offered Hide for a plain shell: %v", items)
	}
	if err := h.tt.ChooseMenuItem(closePaneLabel); err == nil {
		t.Fatal("Close Pane succeeded when only one Pane was open, want disabled")
	}

	// Add Pane Beside via context menu opens a second Pane.
	if err := h.tt.ChooseMenuItem(addPaneBesideLabel); err != nil {
		t.Fatalf("ChooseMenuItem(%q): %v", addPaneBesideLabel, err)
	}
	h.settle("second pane opened", func() bool { return len(v.panes) == 2 && v.panes[1].session != nil })

	// Once an Agent Session runs in Pane 1, Hide appears and hides it.
	firstID := v.panes[0].session.id
	h.d.Apply(sandbox.Update{SandboxID: "s1", Workstation: &sandbox.WorkstationStatus{Sessions: []sandbox.SessionState{
		{ID: firstID, Agent: "claude"},
		{ID: v.panes[1].session.id},
	}}})
	h.tt.Frame()
	p0Box := v.panes[0].box.Bounds()
	h.tt.RightClickAt(ui.Point{X: p0Box.X + p0Box.W/2, Y: p0Box.Y + p0Box.H/2})
	items = h.tt.Menu()
	if !slices.Contains(items, hideLabel) {
		t.Fatalf("terminal context menu missing Hide for a live Agent Session: %v", items)
	}
	if err := h.tt.ChooseMenuItem(hideLabel); err != nil {
		t.Fatalf("ChooseMenuItem(%q): %v", hideLabel, err)
	}
	h.tt.Frame()
	if v.paneOf(v.sessions[0]) != nil {
		t.Fatal("Agent Session was not hidden by terminal context menu Hide")
	}

	// Close Pane from Pane 2's context menu closes it, leaving 1 Pane.
	p1Box := v.panes[1].box.Bounds()
	h.tt.RightClickAt(ui.Point{X: p1Box.X + p1Box.W/2, Y: p1Box.Y + p1Box.H/2})
	if err := h.tt.ChooseMenuItem(closePaneLabel); err != nil {
		t.Fatalf("ChooseMenuItem(%q): %v", closePaneLabel, err)
	}
	h.tt.Frame()
	if len(v.panes) != 1 {
		t.Fatalf("len(v.panes) = %d after context menu Close Pane, want 1", len(v.panes))
	}
}
