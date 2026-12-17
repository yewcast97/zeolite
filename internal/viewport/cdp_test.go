package viewport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/net/websocket"
)

// fakeBrowser speaks enough of the DevTools Protocol to stand in for a
// browser: it lists one page, and on that page's socket it sends a
// screencast frame, then another each time one is acknowledged.
type fakeBrowser struct {
	t      *testing.T
	server *httptest.Server

	mu       sync.Mutex
	commands []command
	sent     int
	pages    []*websocket.Conn
	// at is where its pages are in their history, whose entries have
	// the IDs historyEntries.
	at int
	// opensNothing is whether it refuses to open a page, and socket where
	// it says its own websocket is, where that is not where it is.
	opensNothing bool
	socket       string
	// behind is whether its pages stand behind another: they say so when
	// their screencast starts, and send no frame until they are brought
	// to the front.
	behind bool
	// selected is what its pages say is selected in them, and closed
	// the IDs of the pages it was asked to close.
	selected any
	closed   []string
}

// historyEntries are the IDs of the entries of a page's history, first
// to last.
var historyEntries = []int{11, 12, 13}

type command struct {
	ID     int            `json:"id"`
	Method string         `json:"method"`
	Params map[string]any `json:"params"`
}

func newFakeBrowser(t *testing.T) *fakeBrowser {
	b := &fakeBrowser{t: t}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected HTTP /json/list request")
	})
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Host, "127.0.0.1:") {
			t.Errorf("the browser version was asked with Host %q", r.Host)
		}
		b.mu.Lock()
		socket := b.socket
		b.mu.Unlock()
		if socket == "" {
			socket = "ws://" + r.Host + "/devtools/browser/its-own"
		}
		json.NewEncoder(w).Encode(map[string]any{"Browser": "Chrome/1.0", "webSocketDebuggerUrl": socket})
	})
	mux.Handle("/devtools/browser/its-own", websocket.Handler(b.browser))
	mux.HandleFunc("/json/close/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected HTTP /json/close request: %s", r.URL.Path)
	})
	mux.Handle("/devtools/page/page1", websocket.Handler(b.page))
	mux.Handle("/devtools/page/page2", websocket.Handler(b.page))
	b.server = httptest.NewServer(mux)
	t.Cleanup(b.server.Close)
	return b
}

func registerBrowserTargets(mux *http.ServeMux, targets []map[string]any) {
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/test"})
	})
	mux.Handle("/devtools/browser/test", websocket.Handler(func(ws *websocket.Conn) {
		for {
			var c command
			if err := websocket.JSON.Receive(ws, &c); err != nil {
				return
			}
			switch c.Method {
			case "Target.getTargets":
				websocket.JSON.Send(ws, map[string]any{"id": c.ID, "result": map[string]any{"targetInfos": targets}})
			case "Target.setDiscoverTargets":
				for _, info := range targets {
					websocket.JSON.Send(ws, map[string]any{"method": "Target.targetCreated", "params": map[string]any{"targetInfo": info}})
				}
				websocket.JSON.Send(ws, map[string]any{"id": c.ID, "result": map[string]any{}})
			default:
				websocket.JSON.Send(ws, map[string]any{"id": c.ID, "error": map[string]any{"message": "'" + c.Method + "' wasn't found"}})
			}
		}
	}))
}

func (b *fakeBrowser) dial(ctx context.Context) (io.ReadWriteCloser, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", b.server.Listener.Addr().String())
}

// browser is the browser's own websocket: it handles target discovery,
// creation, and closing, and refuses anything else.
func (b *fakeBrowser) browser(ws *websocket.Conn) {
	b.mu.Lock()
	b.pages = append(b.pages, ws)
	b.mu.Unlock()
	for {
		var c command
		if err := websocket.JSON.Receive(ws, &c); err != nil {
			return
		}
		b.mu.Lock()
		b.commands = append(b.commands, c)
		refuses := b.opensNothing
		b.mu.Unlock()
		switch c.Method {
		case "Target.getTargets":
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "result": map[string]any{"targetInfos": []map[string]any{
				{"targetId": "worker1", "type": "service_worker", "title": "a worker", "url": "https://example.com/worker.js"},
				{"targetId": "page1", "type": "page", "title": "Example Domain", "url": "https://example.com/"},
				{"targetId": "page2", "type": "page", "title": "", "url": "about:blank"},
			}}})
		case "Target.setDiscoverTargets":
			websocket.JSON.Send(ws, map[string]any{"method": "Target.targetCreated", "params": map[string]any{"targetInfo": map[string]any{"targetId": "worker1", "type": "service_worker", "title": "a worker", "url": "https://example.com/worker.js"}}})
			websocket.JSON.Send(ws, map[string]any{"method": "Target.targetCreated", "params": map[string]any{"targetInfo": map[string]any{"targetId": "page1", "type": "page", "title": "Example Domain", "url": "https://example.com/"}}})
			websocket.JSON.Send(ws, map[string]any{"method": "Target.targetCreated", "params": map[string]any{"targetInfo": map[string]any{"targetId": "page2", "type": "page", "title": "", "url": "about:blank"}}})
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "result": map[string]any{}})
		case "Target.createTarget":
			if refuses {
				websocket.JSON.Send(ws, map[string]any{"id": c.ID, "error": map[string]any{"message": "Could not create new page"}})
				continue
			}
			addr, _ := c.Params["url"].(string)
			websocket.JSON.Send(ws, map[string]any{"method": "Target.targetCreated", "params": map[string]any{"targetInfo": map[string]any{"targetId": "page3", "type": "page", "title": "New", "url": addr}}})
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "result": map[string]any{"targetId": "page3"}})
		case "Target.closeTarget":
			tid, _ := c.Params["targetId"].(string)
			b.mu.Lock()
			b.closed = append(b.closed, tid)
			b.mu.Unlock()
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "result": map[string]any{"success": true}})
			websocket.JSON.Send(ws, map[string]any{"method": "Target.targetDestroyed", "params": map[string]any{"targetId": tid}})
		default:
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "error": map[string]any{"message": "'" + c.Method + "' wasn't found"}})
		}
	}
}

func (b *fakeBrowser) frame(ws *websocket.Conn) {
	b.mu.Lock()
	b.sent++
	n := b.sent
	b.mu.Unlock()
	img := image.NewRGBA(image.Rect(0, 0, 64, 36))
	for i := range img.Pix {
		img.Pix[i] = uint8(n * 40)
	}
	img.Set(0, 0, color.White)
	var buf bytes.Buffer
	jpeg.Encode(&buf, img, nil)
	websocket.JSON.Send(ws, map[string]any{
		"method": "Page.screencastFrame",
		"params": map[string]any{
			"data":      base64.StdEncoding.EncodeToString(buf.Bytes()),
			"sessionId": n,
			"metadata":  map[string]any{"deviceWidth": 1280, "deviceHeight": 720},
		},
	})
}

func (b *fakeBrowser) page(ws *websocket.Conn) {
	b.mu.Lock()
	b.pages = append(b.pages, ws)
	b.mu.Unlock()
	for {
		var raw json.RawMessage
		if err := websocket.JSON.Receive(ws, &raw); err != nil {
			return
		}
		var c command
		json.Unmarshal(raw, &c)
		b.mu.Lock()
		b.commands = append(b.commands, c)
		b.mu.Unlock()
		b.mu.Lock()
		behind := b.behind
		b.mu.Unlock()
		visible := func(v bool) {
			websocket.JSON.Send(ws, map[string]any{"method": "Page.screencastVisibilityChanged", "params": map[string]any{"visible": v}})
		}
		switch c.Method {
		case "Page.startScreencast":
			visible(!behind)
			if !behind {
				b.frame(ws)
			}
		case "Page.screencastFrameAck":
			if !behind {
				b.frame(ws)
			}
		case "Page.bringToFront":
			b.mu.Lock()
			b.behind = false
			b.mu.Unlock()
			visible(true)
			b.frame(ws)
		case "Page.getNavigationHistory":
			b.mu.Lock()
			at := b.at
			b.mu.Unlock()
			var entries []map[string]any
			for _, id := range historyEntries {
				entries = append(entries, map[string]any{"id": id})
			}
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "result": map[string]any{"currentIndex": at, "entries": entries}})
		case "Runtime.evaluate":
			b.mu.Lock()
			selected := b.selected
			b.mu.Unlock()
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "result": map[string]any{"result": map[string]any{"type": "string", "value": selected}}})
		case "Page.crash":
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "error": map[string]any{"message": "nothing crashes here"}})
		}
	}
}

// quit closes the pages' sockets, as a browser that exits does.
func (b *fakeBrowser) quit() {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ws := range b.pages {
		ws.Close()
	}
}

func (b *fakeBrowser) framesSent() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent
}

// count is how many commands of a method the browser got.
func (b *fakeBrowser) count(method string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for _, c := range b.commands {
		if c.Method == method {
			n++
		}
	}
	return n
}

func (b *fakeBrowser) command(method string) (command, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := len(b.commands) - 1; i >= 0; i-- {
		if b.commands[i].Method == method {
			return b.commands[i], true
		}
	}
	return command{}, false
}

func (b *fakeBrowser) waitCommand(method string) command {
	b.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if c, ok := b.command(method); ok {
			return c
		}
		if time.Now().After(deadline) {
			b.t.Fatalf("the browser never got %s", method)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestScreencastIsPacedByItsReader(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, b.dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if start := b.waitCommand("Page.startScreencast"); start.Params["format"] != "jpeg" || start.Params["maxWidth"] != float64(DefaultFrameWidth) || start.Params["maxHeight"] != float64(DefaultFrameHeight) {
		t.Errorf("screencast started with %v", start.Params)
	}

	f, err := s.Next(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f.Image.Bounds().Dx() != 64 || f.PageWidth != 1280 || f.PageHeight != 720 {
		t.Errorf("frame %v, page %vx%v", f.Image.Bounds(), f.PageWidth, f.PageHeight)
	}
	// A JPEG of this kind decodes to planes the dashboard can show as
	// they are.
	if ycc, ok := f.Image.(*image.YCbCr); !ok || ycc.SubsampleRatio != image.YCbCrSubsampleRatio420 {
		t.Errorf("the frame decoded to %T", f.Image)
	}

	// Until the frame is said to have been shown, the browser is not
	// asked for another.
	time.Sleep(200 * time.Millisecond)
	if n := b.framesSent(); n != 1 {
		t.Fatalf("%d frames were sent before the first was acknowledged", n)
	}
	if _, acked := b.command("Page.screencastFrameAck"); acked {
		t.Fatal("the first frame was acknowledged before Next was called again")
	}

	if _, err := s.Next(ctx); err != nil {
		t.Fatal(err)
	}
	if ack := b.waitCommand("Page.screencastFrameAck"); ack.Params["sessionId"] != float64(1) {
		t.Errorf("acknowledged %v", ack.Params)
	}
	if n := b.framesSent(); n != 2 {
		t.Errorf("%d frames sent after one acknowledgement", n)
	}
}

func TestInputReachesTheBrowser(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, b.dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	s.Pointer(PointerPressed, 640, 360, 0, 1, Shift)
	if c := b.waitCommand("Input.dispatchMouseEvent"); c.Params["type"] != "mousePressed" || c.Params["x"] != float64(640) || c.Params["button"] != "left" || c.Params["modifiers"] != float64(Shift) {
		t.Errorf("pointer press sent as %v", c.Params)
	}
	s.Pointer(PointerMoved, 10, 20, -1, 0, 0)
	time.Sleep(50 * time.Millisecond)
	if c := b.waitCommand("Input.dispatchMouseEvent"); c.Params["type"] != "mouseMoved" || c.Params["button"] != "none" {
		t.Errorf("pointer move sent as %v", c.Params)
	}
	s.Scroll(100, 100, 0, 120, 0)
	time.Sleep(50 * time.Millisecond)
	if c := b.waitCommand("Input.dispatchMouseEvent"); c.Params["type"] != "mouseWheel" || c.Params["deltaY"] != float64(120) {
		t.Errorf("scroll sent as %v", c.Params)
	}
	s.Text("你好")
	if c := b.waitCommand("Input.insertText"); c.Params["text"] != "你好" {
		t.Errorf("text sent as %v", c.Params)
	}
	s.PressKey(KeyBackspace, true, 0)
	if c := b.waitCommand("Input.dispatchKeyEvent"); c.Params["type"] != "rawKeyDown" || c.Params["key"] != "Backspace" || c.Params["windowsVirtualKeyCode"] != float64(8) {
		t.Errorf("key sent as %v", c.Params)
	}
	s.PressKey(KeyEnter, true, 0)
	time.Sleep(50 * time.Millisecond)
	if c := b.waitCommand("Input.dispatchKeyEvent"); c.Params["type"] != "char" || c.Params["text"] != "\r" {
		t.Errorf("Enter did not type its character: %v", c.Params)
	}
}

// What an input method composes is shown in the page as it is composed,
// its caret counted as the browser counts, and ends with an empty text.
func TestCompositionReachesTheBrowser(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, b.dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// The caret is after two characters, the first of which the browser
	// counts as two units.
	s.Compose("😀ni hao", 2)
	if c := b.waitCommand("Input.imeSetComposition"); c.Params["text"] != "😀ni hao" || c.Params["selectionStart"] != float64(3) || c.Params["selectionEnd"] != float64(3) {
		t.Errorf("a composition sent as %v", c.Params)
	}
	// A caret beyond the text is at its end.
	s.Compose("ni", 9)
	time.Sleep(50 * time.Millisecond)
	if c := b.waitCommand("Input.imeSetComposition"); c.Params["text"] != "ni" || c.Params["selectionStart"] != float64(2) {
		t.Errorf("a composition whose caret is beyond it sent as %v", c.Params)
	}
	s.Compose("", 0)
	time.Sleep(50 * time.Millisecond)
	if c := b.waitCommand("Input.imeSetComposition"); c.Params["text"] != "" || c.Params["selectionStart"] != float64(0) {
		t.Errorf("the end of a composition sent as %v", c.Params)
	}
}

// The commands of an Edit menu reach the page as editing commands, on a
// key event that names no key. What is selected is the page's answer,
// taken up to a length and never as anything but text. A browser
// connection closes the Browser Tab asked for, and no other.
func TestEditingSelectionAndClosing(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, b.dial, 9222, "page2")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	s.Edit(EditSelectAll)
	b.waitCommand("Input.dispatchKeyEvent")
	time.Sleep(50 * time.Millisecond)
	b.mu.Lock()
	var keys []command
	for _, c := range b.commands {
		if c.Method == "Input.dispatchKeyEvent" {
			keys = append(keys, c)
		}
	}
	b.mu.Unlock()
	if len(keys) != 2 || keys[0].Params["type"] != "rawKeyDown" || !slices.Equal(keys[0].Params["commands"].([]any), []any{"selectAll"}) || keys[0].Params["key"] != nil || keys[1].Params["type"] != "keyUp" || keys[1].Params["commands"] != nil {
		t.Errorf("Select All sent as %v", keys)
	}

	selects := func(what any) string {
		t.Helper()
		b.mu.Lock()
		b.selected = what
		b.mu.Unlock()
		text, err := s.Selection(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	if got := selects("你好, page"); got != "你好, page" {
		t.Errorf("the selection is %q", got)
	}
	if c := b.waitCommand("Runtime.evaluate"); c.Params["returnByValue"] != true || !strings.Contains(c.Params["expression"].(string), "getSelection") {
		t.Errorf("the selection was asked for with %v", c.Params)
	}
	// A page that answers with something else than text selected none.
	if got := selects(map[string]any{"not": "text"}); got != "" {
		t.Errorf("a selection that is no text is %q", got)
	}
	// A long one is cut, never in the middle of a character, and reports
	// ErrSelectionTruncated alongside the truncated prefix.
	long := strings.Repeat("好", maxSelection/3+10)
	b.mu.Lock()
	b.selected = long
	b.mu.Unlock()
	if got, err := s.Selection(ctx); !errors.Is(err, ErrSelectionTruncated) || len(got) > maxSelection || len(got) < maxSelection-3 || !strings.HasPrefix(long, got) {
		t.Errorf("a selection of %d bytes was taken as %d (%v), want ErrSelectionTruncated", len(long), len(got), err)
	}

	br, err := OpenBrowser(ctx, b.dial, 9222)
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()
	if err := br.CloseTab(ctx, s.Tab()); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	closed := slices.Clone(b.closed)
	b.mu.Unlock()
	if !slices.Equal(closed, []string{"page2"}) {
		t.Errorf("the browser was asked to close %q, want the Browser Tab the stream shows", closed)
	}
}

// Back and Forward send the Browser Tab shown to the entry before and
// after the one it is at in its own history, which the browser is asked
// for; at an end of it nothing is sent. An answer is its asker's alone,
// and a stream that ends answers whoever still waits.
func TestBackAndForward(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, b.dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	at := func(i int) {
		b.mu.Lock()
		b.at = i
		b.mu.Unlock()
	}

	at(1)
	if err := s.Back(ctx); err != nil {
		t.Fatal(err)
	}
	if c := b.waitCommand("Page.navigateToHistoryEntry"); c.Params["entryId"] != float64(historyEntries[0]) {
		t.Errorf("Back from the second entry sent the Browser Tab to %v", c.Params)
	}
	if err := s.Forward(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if c := b.waitCommand("Page.navigateToHistoryEntry"); c.Params["entryId"] != float64(historyEntries[2]) {
		t.Errorf("Forward from the second entry sent the Browser Tab to %v", c.Params)
	}

	// At the first entry Back sends nothing, and Forward at the last.
	sent := b.count("Page.navigateToHistoryEntry")
	at(0)
	if err := s.Back(ctx); err != nil {
		t.Fatal(err)
	}
	at(len(historyEntries) - 1)
	if err := s.Forward(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := b.count("Page.navigateToHistoryEntry"); n != sent {
		t.Errorf("at the ends of its history the Browser Tab was sent somewhere %d times", n-sent)
	}

	// What the browser refuses is an error, in the browser's words.
	var none struct{}
	if err := s.ask(ctx, "Page.crash", map[string]any{}, &none); err == nil || !strings.Contains(err.Error(), "nothing crashes here") {
		t.Errorf("a command the browser refused gave %v", err)
	}
	// An answer that never comes is waited for no longer than ctx lasts,
	// or the stream.
	brief, stop := context.WithTimeout(ctx, 50*time.Millisecond)
	defer stop()
	if err := s.ask(brief, "Page.enable", map[string]any{}, &none); err != context.DeadlineExceeded {
		t.Errorf("an answer that never came gave %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- s.ask(ctx, "Page.enable", map[string]any{}, &none) }()
	time.Sleep(50 * time.Millisecond)
	b.quit()
	select {
	case err := <-waited:
		if err == nil || !strings.Contains(err.Error(), "the stream ended") {
			t.Errorf("the end of the stream answered %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("an asker outlived its stream")
	}
	if len(s.asked) != 0 {
		t.Errorf("%d answers are still waited for", len(s.asked))
	}
}

// The Dashboard supplies the operation when it displays these errors.
func TestViewportOperationsReturnTheirCause(t *testing.T) {
	done := make(chan struct{})
	close(done)
	s := &Stream{done: done, err: io.EOF}
	failDial := func(context.Context) (io.ReadWriteCloser, error) { return nil, io.EOF }
	ctx := context.Background()
	if _, err := s.Next(ctx); err != io.EOF {
		t.Errorf("ended stream returned %v", err)
	}
	if err := (&Stream{}).Close(); err != nil {
		t.Errorf("closing a zero stream returned %v", err)
	}
	if _, err := OpenBrowser(ctx, failDial, 9222); !errors.Is(err, io.EOF) {
		t.Errorf("opening a browser returned %v", err)
	}
	if _, err := OpenCDP(ctx, failDial, 9222, ""); !errors.Is(err, io.EOF) {
		t.Errorf("opening a stream returned %v", err)
	}
}

func TestStreamEnds(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, b.dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Next(ctx); err != nil {
		t.Fatal(err)
	}
	b.quit()
	if _, err := s.Next(ctx); err == nil {
		t.Error("a stream whose browser went away gave a frame")
	}
	s.Close()

	// A browser with no Browser Tab.
	emptyMux := http.NewServeMux()
	registerBrowserTargets(emptyMux, nil)
	empty := httptest.NewServer(emptyMux)
	defer empty.Close()
	_, err = OpenCDP(ctx, func(ctx context.Context) (io.ReadWriteCloser, error) {
		return net.Dial("tcp", empty.Listener.Addr().String())
	}, 9222, "")
	if err == nil || !strings.Contains(err.Error(), "no Browser Tab") {
		t.Errorf("a browser without Browser Tabs gave %v", err)
	}
}

// The browser's pages are its Browser Tabs, in its order, with what each
// calls itself and where it is. A stream shows the first, or the one it
// was asked for, and brings neither to the front; and it sends the one
// it shows to an address.
func TestBrowserTabs(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, err := OpenCDP(ctx, b.dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	b.waitCommand("Page.startScreencast")
	if first.Tab() != "page1" {
		t.Errorf("a stream that was asked for no Browser Tab shows %q, want the first", first.Tab())
	}
	br, err := OpenBrowser(ctx, b.dial, 9222)
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()
	tabs, err := br.NextTabs(ctx)
	want := []BrowserTab{{ID: "page1", Title: "Example Domain", Address: "https://example.com/"}, {ID: "page2", Address: "about:blank"}}
	if err != nil || !slices.Equal(tabs, want) {
		t.Fatalf("the Browser Tabs are %+v (%v), want %+v", tabs, err, want)
	}

	second, err := OpenCDP(ctx, b.dial, 9222, "page2")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if second.Tab() != "page2" {
		t.Errorf("a stream asked for page2 shows %q", second.Tab())
	}
	second.Navigate("https://example.org/next")
	if c := b.waitCommand("Page.navigate"); c.Params["url"] != "https://example.org/next" {
		t.Errorf("the Browser Tab was sent to %v", c.Params)
	}
	// The commands of a socket come in order: by now the browser has
	// whatever the stream sent it at its start.
	if _, fronted := b.command("Page.bringToFront"); fronted {
		t.Error("a stream that was opened brought its Browser Tab to the front")
	}

	// An ID the browser does not list opens nothing: it is never put in
	// a path.
	for _, gone := range []string{"page3", "../../json/close/page1", "worker1"} {
		if s, err := OpenCDP(ctx, b.dial, 9222, gone); err == nil {
			s.Close()
			t.Errorf("a stream was opened on %q", gone)
		}
	}
}

// A Browser Tab that stands behind another in its window draws nothing:
// its stream says that it is behind, as the browser said, and gives no
// frame, until it is asked to bring the tab to the front.
func TestAStreamSaysThatItsBrowserTabIsBehind(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	seen, err := OpenCDP(ctx, b.dial, 9222, "page1")
	if err != nil {
		t.Fatal(err)
	}
	defer seen.Close()
	if _, err := seen.Next(ctx); err != nil || seen.Behind() {
		t.Fatalf("a Browser Tab in front gave its frame with %v, and is said to be behind: %v", err, seen.Behind())
	}

	b.mu.Lock()
	b.behind = true
	b.mu.Unlock()
	s, err := OpenCDP(ctx, b.dial, 9222, "page2")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	select {
	case <-s.BehindChanged():
	case <-time.After(3 * time.Second):
		t.Fatal("the stream of a Browser Tab behind another never signalled BehindChanged")
	}
	if !s.Behind() {
		t.Fatal("the stream of a Browser Tab behind another did not report Behind")
	}
	soon, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	if _, err := s.Next(soon); err == nil {
		t.Error("the stream of a Browser Tab behind another gave a frame")
	}
	stop()
	if b.count("Page.bringToFront") != 0 {
		t.Fatal("a Browser Tab was brought to the front unasked")
	}

	if err := s.Front(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.BehindChanged():
	case <-time.After(3 * time.Second):
		t.Fatal("bringing a Browser Tab forward never signalled BehindChanged")
	}
	if _, err := s.Next(ctx); err != nil || s.Behind() {
		t.Errorf("brought to the front, the Browser Tab gave its frame with %v, and is said to be behind: %v", err, s.Behind())
	}
}

// A new Browser Tab is opened by the browser itself, at an address as it
// is, with the escapes of its own, in the browser's single window so that
// background tabs are throttled by the browser. A browser that opens none
// is an error, in its words, and one that does not say where its own
// websocket is, is asked nothing.
func TestNewTab(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	br, err := OpenBrowser(ctx, b.dial, 9222)
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()
	for _, address := range []string{
		"https://example.com/",
		"https://accounts.example.com/o/auth?redirect_uri=http%3A%2F%2Flocalhost%3A8085%2Fcallback&scope=a%20b+c&x=%2B#state%41",
		"https://example.com/a b?q=你好&r=100%",
		"about:blank",
	} {
		tab, err := br.NewTab(ctx, address)
		if err != nil || tab != "page3" {
			t.Errorf("a Browser Tab asked for at %q is %q (%v)", address, tab, err)
		}
		c := b.waitCommand("Target.createTarget")
		if c.Params["url"] != address || len(c.Params) != 1 {
			t.Errorf("a Browser Tab at %q was asked of the browser as %v", address, c.Params)
		}
	}
	if b.count("Page.bringToFront") != 0 {
		t.Error("opening a Browser Tab brought one to the front")
	}

	b.mu.Lock()
	b.opensNothing = true
	b.mu.Unlock()
	if tab, err := br.NewTab(ctx, "https://example.com/"); err == nil || err.Error() != "Target.createTarget: Could not create new page" {
		t.Errorf("a browser that opens nothing gave %q (%v)", tab, err)
	}

	// What the browser says of its own websocket goes into a path: one
	// that is not its own websocket's is asked nothing.
	asked := b.count("Target.createTarget")
	for _, socket := range []string{"", "ws://127.0.0.1:9222/json/close/page1", "ws://127.0.0.1:9222/devtools/page/page1", "ws://127.0.0.1:9222/devtools/browser/../../json/close/page1", "ws://127.0.0.1:9222/devtools/browser/its-own?x=1", "::"} {
		b.mu.Lock()
		b.opensNothing, b.socket = false, socket
		if socket == "" {
			b.socket = "http://127.0.0.1:9222/"
		}
		b.mu.Unlock()
		if bad, err := OpenBrowser(ctx, b.dial, 9222); err == nil {
			bad.Close()
			t.Errorf("OpenBrowser accepted websocket %q", socket)
		}
		if s, err := OpenCDP(ctx, b.dial, 9222, ""); err == nil {
			s.Close()
			t.Errorf("OpenCDP accepted websocket %q", socket)
		}
	}
	b.mu.Lock()
	closed := len(b.closed)
	b.mu.Unlock()
	if b.count("Target.createTarget") != asked || closed != 0 {
		t.Errorf("a browser that did not say where its websocket is was asked %d commands, and to close %d pages", b.count("Target.createTarget")-asked, closed)
	}
}

func TestAddress(t *testing.T) {
	for typed, want := range map[string]string{
		"":                             "",
		"  ":                           "",
		"example.com":                  "https://example.com",
		" example.com/a?b=c ":          "https://example.com/a?b=c",
		"example.com:8443/x":           "https://example.com:8443/x",
		"http://example.com":           "http://example.com",
		"https://example.com/":         "https://example.com/",
		"file:///workspace/index.html": "file:///workspace/index.html",
		"about:blank":                  "about:blank",
		"localhost:8000":               "http://localhost:8000",
		"localhost":                    "http://localhost",
		"127.0.0.1:8000/site":          "http://127.0.0.1:8000/site",
		"[::1]:3000":                   "http://[::1]:3000",
		"198.51.101.4":                 "https://198.51.101.4",
		"example.com/p?u=https://a":    "https://example.com/p?u=https://a",
		"foo:bar?u=http://a":           "https://foo:bar?u=http://a",
	} {
		if got := Address(typed); got != want {
			t.Errorf("the address of %q is %q, want %q", typed, got, want)
		}
	}
}

// Closing a stream closes its underlying connection directly and does not
// wait behind a blocked write on a stalled browser.
func TestCloseDoesNotWaitBehindABlockedWrite(t *testing.T) {
	stop := make(chan struct{})
	mux := http.NewServeMux()
	registerBrowserTargets(mux, []map[string]any{{"targetId": "page1", "type": "page", "title": "x", "url": "about:blank"}})
	mux.Handle("/devtools/page/page1", websocket.Handler(func(ws *websocket.Conn) {
		<-stop // never reads
	}))
	server := httptest.NewServer(mux)
	defer server.Close()
	defer close(stop)
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	sent := make(chan error, 1)
	go func() { sent <- s.Text(strings.Repeat("x", 8<<20)) }()
	select {
	case err := <-sent:
		t.Fatalf("the write returned before Close: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Errorf("Close returned %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close blocked behind an active write")
	}
	select {
	case <-sent:
	case <-time.After(3 * time.Second):
		t.Fatal("the blocked write did not unblock after Close")
	}
}

// Frames larger than requested or with forged oversized JPEG headers are
// skipped without decoding or stalling the screencast.
func TestOversizedAndHeaderBombFramesAreSkippedWithoutStalling(t *testing.T) {
	const side = 6000
	big := image.NewGray(image.Rect(0, 0, side, side))
	var bigBuf bytes.Buffer
	if err := jpeg.Encode(&bigBuf, big, nil); err != nil {
		t.Fatal(err)
	}
	oversized := base64.StdEncoding.EncodeToString(bigBuf.Bytes())

	small := image.NewRGBA(image.Rect(0, 0, 16, 16))
	var sb bytes.Buffer
	if err := jpeg.Encode(&sb, small, nil); err != nil {
		t.Fatal(err)
	}
	raw := append([]byte(nil), sb.Bytes()...)
	at := bytes.Index(raw, []byte{0xFF, 0xC0})
	if at < 0 {
		t.Fatal("no SOF0 marker")
	}
	raw[at+5], raw[at+6] = 0x4E, 0x20 // 20000
	raw[at+7], raw[at+8] = 0x4E, 0x20 // 20000
	bomb := base64.StdEncoding.EncodeToString(raw)

	good := image.NewRGBA(image.Rect(0, 0, 64, 36))
	var goodBuf bytes.Buffer
	if err := jpeg.Encode(&goodBuf, good, nil); err != nil {
		t.Fatal(err)
	}
	valid := base64.StdEncoding.EncodeToString(goodBuf.Bytes())

	var mu sync.Mutex
	var acks []int
	mux := http.NewServeMux()
	registerBrowserTargets(mux, []map[string]any{{"targetId": "page1", "type": "page", "title": "x", "url": "about:blank"}})
	mux.Handle("/devtools/page/page1", websocket.Handler(func(ws *websocket.Conn) {
		step := 0
		sendFrame := func(data string, id int) {
			websocket.JSON.Send(ws, map[string]any{
				"method": "Page.screencastFrame",
				"params": map[string]any{
					"data":      data,
					"sessionId": id,
					"metadata":  map[string]any{"deviceWidth": 1280, "deviceHeight": 720},
				},
			})
		}
		for {
			var c command
			if err := websocket.JSON.Receive(ws, &c); err != nil {
				return
			}
			switch c.Method {
			case "Page.startScreencast":
				step = 1
				sendFrame(oversized, 1)
			case "Page.screencastFrameAck":
				id := int(c.Params["sessionId"].(float64))
				mu.Lock()
				acks = append(acks, id)
				mu.Unlock()
				step++
				switch step {
				case 2:
					sendFrame(bomb, 2)
				case 3:
					sendFrame(valid, 3)
				}
			}
		}
	}))
	server := httptest.NewServer(mux)
	defer server.Close()
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	f, err := s.Next(ctx)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if b := f.Image.Bounds(); b.Dx() != 64 || b.Dy() != 36 {
		t.Fatalf("Next returned frame of %v, want 64x36 valid frame", b)
	}
	if allocMB := (after.TotalAlloc - before.TotalAlloc) >> 20; allocMB > 32 {
		t.Errorf("skipping oversized and header-bomb frames allocated %d MiB", allocMB)
	}
	mu.Lock()
	gotAcks := append([]int(nil), acks...)
	mu.Unlock()
	if !slices.Equal(gotAcks, []int{1, 2}) {
		t.Errorf("dropped frames acked %v, want [1 2]", gotAcks)
	}
}

// Listing Browser Tabs bounds an oversized address on one tab, skips
// invalid target IDs, strips control and bidi characters from titles,
// and still allows opening another Browser Tab.
func TestListingBoundsOversizedTargetsAndSanitizesTitles(t *testing.T) {
	long := "data:text/html," + strings.Repeat("a", 1100000)
	mux := http.NewServeMux()
	registerBrowserTargets(mux, []map[string]any{
		{"targetId": "page1", "type": "page", "title": "hi\x1b[31m\u202e\nthere", "url": long, "extra": map[string]any{"nested": []any{1, true, nil, strings.Repeat("z", 50000)}}},
		{"targetId": "../escape", "type": "page", "title": "bad", "url": "https://example.com/"},
		{"targetId": "page2", "type": "page", "title": "y", "url": "about:blank"},
	})
	mux.Handle("/devtools/page/page2", websocket.Handler(func(ws *websocket.Conn) {
		var raw json.RawMessage
		for websocket.JSON.Receive(ws, &raw) == nil {
		}
	}))
	server := httptest.NewServer(mux)
	defer server.Close()
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	br, err := OpenBrowser(ctx, dial, 9222)
	if err != nil {
		t.Fatalf("OpenBrowser failed on oversized listing: %v", err)
	}
	defer br.Close()
	tabs, err := br.NextTabs(ctx)
	if err != nil {
		t.Fatalf("NextTabs failed on oversized listing: %v", err)
	}
	if len(tabs) != 2 || tabs[0].ID != "page1" || tabs[1].ID != "page2" || tabs[1].Address != "about:blank" {
		t.Fatalf("Tabs = %+v", tabs)
	}
	if len(tabs[0].Address) > maxTabAddressBytes || !utf8.ValidString(tabs[0].Address) {
		t.Errorf("page1 address length %d (valid=%v)", len(tabs[0].Address), utf8.ValidString(tabs[0].Address))
	}
	if tabs[0].Title != "hi[31m there" {
		t.Errorf("sanitized title = %q, want %q", tabs[0].Title, "hi[31m there")
	}
	s, err := OpenCDP(ctx, dial, 9222, "page2")
	if err != nil {
		t.Fatalf("OpenCDP on page2 failed: %v", err)
	}
	s.Close()
}

// A browser that accepts the connection and never answers the websocket
// handshake returns when ctx expires.
func TestHandshakeIsBoundedByContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var mu sync.Mutex
	first := true
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			isFirst := first
			first = false
			mu.Unlock()
			if isFirst {
				go func() {
					buf := make([]byte, 4096)
					c.Read(buf)
					body := `{"webSocketDebuggerUrl":"ws://127.0.0.1:9222/devtools/browser/its-own"}`
					io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n"+body)
					c.Close()
				}()
				continue
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := OpenCDP(ctx, dial, 9222, ""); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("OpenCDP returned %v, want context.DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OpenCDP did not respect ctx during websocket handshake")
	}
}

// Unbounded HTTP headers fail within the header budget, and untrusted
// browser error messages are truncated before returning.
func TestUnboundedHeadersAndErrorMessagesAreBounded(t *testing.T) {
	// Endless headers.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 1024)
		c.Read(buf)
		io.WriteString(c, "HTTP/1.1 200 OK\r\n")
		line := "X-Pad: " + strings.Repeat("a", 4096) + "\r\n"
		for range 100 {
			if _, err := io.WriteString(c, line); err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialHdr := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
	if _, err := OpenBrowser(ctx, dialHdr, 9222); err == nil {
		t.Fatal("endless HTTP headers succeeded")
	}

	// Huge non-200 HTTP error body is truncated.
	httpErrMux := http.NewServeMux()
	httpErrMux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, strings.Repeat("E", 50000))
	})
	httpErrServer := httptest.NewServer(httpErrMux)
	defer httpErrServer.Close()
	dialHTTPErr := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", httpErrServer.Listener.Addr().String())
	}
	if _, err := OpenBrowser(ctx, dialHTTPErr, 9222); err == nil || len(err.Error()) > 400 {
		t.Errorf("huge HTTP error returned err of length %d: %v", len(err.Error()), err)
	}

	// Huge CDP error message is truncated.
	cdpErrMux := http.NewServeMux()
	cdpErrMux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/its-own"})
	})
	cdpErrMux.Handle("/devtools/browser/its-own", websocket.Handler(func(ws *websocket.Conn) {
		var c command
		if websocket.JSON.Receive(ws, &c) == nil {
			websocket.JSON.Send(ws, map[string]any{"id": c.ID, "error": map[string]any{"message": strings.Repeat("M", 10000)}})
		}
	}))
	cdpErrServer := httptest.NewServer(cdpErrMux)
	defer cdpErrServer.Close()
	dialCDPErr := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", cdpErrServer.Listener.Addr().String())
	}
	if _, err := OpenBrowser(ctx, dialCDPErr, 9222); err == nil || len(err.Error()) > 400 {
		t.Errorf("huge CDP error returned err of length %d: %v", len(err.Error()), err)
	}
}

// A duplicate answer for the same command ID never blocks the stream's
// reader goroutine.
func TestDuplicateCommandAnswerDoesNotStallReader(t *testing.T) {
	mux := http.NewServeMux()
	registerBrowserTargets(mux, []map[string]any{{"targetId": "page1", "type": "page", "title": "x", "url": "about:blank"}})
	mux.Handle("/devtools/page/page1", websocket.Handler(func(ws *websocket.Conn) {
		for {
			var c command
			if err := websocket.JSON.Receive(ws, &c); err != nil {
				return
			}
			if c.Method == "Page.getNavigationHistory" {
				// Send the same ID three times in a row.
				reply := map[string]any{"id": c.ID, "result": map[string]any{"currentIndex": 0, "entries": []any{}}}
				websocket.JSON.Send(ws, reply)
				websocket.JSON.Send(ws, reply)
				websocket.JSON.Send(ws, reply)
			}
		}
	}))
	server := httptest.NewServer(mux)
	defer server.Close()
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Back(ctx); err != nil {
		t.Fatal(err)
	}
	// If the reader had stalled on the duplicate answer, a second Back would time out.
	if err := s.Back(ctx); err != nil {
		t.Fatalf("second command after duplicate answers failed: %v", err)
	}
}

func TestOpenBrowserStreamsTabEventsAndRunsCommands(t *testing.T) {
	prevDelays := titleRefreshDelays
	titleRefreshDelays = []time.Duration{20 * time.Millisecond, 60 * time.Millisecond}
	t.Cleanup(func() { titleRefreshDelays = prevDelays })

	var dials int
	var dialMu sync.Mutex
	var wsConn *websocket.Conn
	var sendMu sync.Mutex
	sendWS := func(ws *websocket.Conn, v any) {
		sendMu.Lock()
		defer sendMu.Unlock()
		_ = websocket.JSON.Send(ws, v)
	}
	var stateMu sync.Mutex
	mockTargets := []map[string]any{
		{"targetId": "ui1", "type": "browser_ui", "title": "chrome", "url": "chrome://top"},
		{"targetId": "t1", "type": "page", "title": "Home\n\u202e", "url": "https://example.com/"},
	}
	var getTargetsCount int
	wsReady := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"webSocketDebuggerUrl": "ws://" + r.Host + "/devtools/browser/one"})
	})
	mux.HandleFunc("/json/list", func(w http.ResponseWriter, r *http.Request) {
		t.Error("OpenBrowser unexpectedly polled /json/list")
	})
	mux.Handle("/devtools/browser/one", websocket.Handler(func(ws *websocket.Conn) {
		wsConn = ws
		close(wsReady)
		for {
			var c command
			if err := websocket.JSON.Receive(ws, &c); err != nil {
				return
			}
			switch c.Method {
			case "Target.setDiscoverTargets":
				stateMu.Lock()
				snap := slices.Clone(mockTargets)
				stateMu.Unlock()
				for _, info := range snap {
					sendWS(ws, map[string]any{"method": "Target.targetCreated", "params": map[string]any{"targetInfo": info}})
				}
				sendWS(ws, map[string]any{"id": c.ID, "result": map[string]any{}})
			case "Target.createTarget":
				addr, _ := c.Params["url"].(string)
				interim := map[string]any{"targetId": "t2", "type": "page", "title": addr, "url": addr}
				// Simulate Chromium parsing <title> after commit without firing a
				// second Target.targetInfoChanged event.
				parsed := map[string]any{"targetId": "t2", "type": "page", "title": "Parsed Second", "url": addr}
				stateMu.Lock()
				mockTargets = append(mockTargets, parsed)
				stateMu.Unlock()
				sendWS(ws, map[string]any{"method": "Target.targetCreated", "params": map[string]any{"targetInfo": interim}})
				sendWS(ws, map[string]any{"id": c.ID, "result": map[string]any{"targetId": "t2"}})
			case "Target.getTargets":
				stateMu.Lock()
				getTargetsCount++
				snap := slices.Clone(mockTargets)
				stateMu.Unlock()
				sendWS(ws, map[string]any{"id": c.ID, "result": map[string]any{"targetInfos": snap}})
			case "Target.closeTarget":
				tid, _ := c.Params["targetId"].(string)
				stateMu.Lock()
				mockTargets = slices.DeleteFunc(mockTargets, func(m map[string]any) bool { return m["targetId"] == tid })
				stateMu.Unlock()
				sendWS(ws, map[string]any{"id": c.ID, "result": map[string]any{"success": true}})
				sendWS(ws, map[string]any{"method": "Target.targetDestroyed", "params": map[string]any{"targetId": tid}})
			default:
				sendWS(ws, map[string]any{"id": c.ID, "error": map[string]any{"code": -32601, "message": "not found"}})
			}
		}
	}))
	server := httptest.NewServer(mux)
	defer server.Close()
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		dialMu.Lock()
		dials++
		dialMu.Unlock()
		var d net.Dialer
		return d.DialContext(ctx, "tcp", server.Listener.Addr().String())
	}

	openCtx, cancelOpen := context.WithTimeout(context.Background(), 5*time.Second)
	br, err := OpenBrowser(openCtx, dial, 9222)
	cancelOpen() // Persistent connection must outlive OpenBrowser's startup ctx.
	if err != nil {
		t.Fatal(err)
	}
	defer br.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tabs, err := br.NextTabs(ctx)
	if err != nil || !slices.Equal(tabs, []BrowserTab{{ID: "t1", Title: "Home", Address: "https://example.com/"}}) {
		t.Fatalf("initial NextTabs = %+v (%v)", tabs, err)
	}

	id, err := br.NewTab(ctx, "https://example.org/docs")
	if err != nil || id != "t2" {
		t.Fatalf("NewTab = %q (%v)", id, err)
	}
	// First NextTabs reflects targetCreated (or coalesced Target.getTargets);
	// follow-up Target.getTargets delivers the parsed <title> without polling.
	for {
		tabs, err = br.NextTabs(ctx)
		if err != nil {
			t.Fatalf("after NewTab, NextTabs error: %v", err)
		}
		if len(tabs) == 2 && tabs[1].ID == "t2" && tabs[1].Title == "Parsed Second" && tabs[1].Address == "https://example.org/docs" {
			break
		}
	}

	<-wsReady
	stateMu.Lock()
	for i, m := range mockTargets {
		if m["targetId"] == "t2" {
			mockTargets[i] = map[string]any{"targetId": "t2", "type": "page", "title": "Docs", "url": "https://example.org/docs/v2"}
		}
	}
	stateMu.Unlock()
	sendWS(wsConn, map[string]any{"method": "Target.targetInfoChanged", "params": map[string]any{"targetInfo": map[string]any{"targetId": "t2", "type": "page", "title": "Docs", "url": "https://example.org/docs/v2"}}})
	tabs, err = br.NextTabs(ctx)
	if err != nil || len(tabs) != 2 || tabs[1].Title != "Docs" || tabs[1].Address != "https://example.org/docs/v2" {
		t.Fatalf("after targetInfoChanged, NextTabs = %+v (%v)", tabs, err)
	}

	// Once refresh delays elapse with no further target events, traffic stops.
	time.Sleep(150 * time.Millisecond)
	stateMu.Lock()
	idleCount := getTargetsCount
	stateMu.Unlock()
	time.Sleep(120 * time.Millisecond)
	stateMu.Lock()
	afterIdle := getTargetsCount
	stateMu.Unlock()
	if afterIdle != idleCount {
		t.Errorf("Target.getTargets kept polling while idle (%d -> %d)", idleCount, afterIdle)
	}

	if err := br.CloseTab(ctx, "t2"); err != nil {
		t.Fatalf("CloseTab: %v", err)
	}
	tabs, err = br.NextTabs(ctx)
	if err != nil || len(tabs) != 1 || tabs[0].ID != "t1" {
		t.Fatalf("after CloseTab, NextTabs = %+v (%v)", tabs, err)
	}

	dialMu.Lock()
	gotDials := dials
	dialMu.Unlock()
	if gotDials != 2 {
		t.Errorf("OpenBrowser + NewTab + CloseTab dialed %d times, want 2 (/json/version + 1 persistent ws)", gotDials)
	}

	if err := br.CloseTab(ctx, ""); err == nil {
		t.Error("CloseTab accepted empty ID")
	}

	// Close unblocks waiting NextTabs.
	waitErr := make(chan error, 1)
	go func() {
		_, err := br.NextTabs(ctx)
		waitErr <- err
	}()
	time.Sleep(20 * time.Millisecond)
	br.Close()
	select {
	case err := <-waitErr:
		if err == nil {
			t.Error("NextTabs returned nil error after Close")
		}
	case <-time.After(time.Second):
		t.Fatal("NextTabs did not unblock after Close")
	}
}

func TestStreamResizeClampsAndUpdatesScreencast(t *testing.T) {
	b := newFakeBrowser(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := OpenCDP(ctx, b.dial, 9222, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	if err := s.Resize(1440, 900); err != nil {
		t.Fatal(err)
	}
	b.waitCommand("Page.stopScreencast")
	m := b.waitCommand("Emulation.setDeviceMetricsOverride")
	if m.Params["width"] != float64(1440) || m.Params["height"] != float64(900) || m.Params["deviceScaleFactor"] != float64(1) || m.Params["mobile"] != false {
		t.Errorf("Resize(1440, 900) sent metrics %v", m.Params)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		sc, ok := b.command("Page.startScreencast")
		if ok && sc.Params["maxWidth"] == float64(1440) && sc.Params["maxHeight"] == float64(900) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Resize did not update screencast size: %v", sc.Params)
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := s.Resize(50, 5000); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		sc, _ := b.command("Page.startScreencast")
		if sc.Params["maxWidth"] == float64(MinFrameWidth) && sc.Params["maxHeight"] == float64(MaxFrameHeight) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Resize(50, 5000) did not clamp: %v", sc.Params)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
