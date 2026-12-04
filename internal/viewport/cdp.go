// Package viewport reads Viewport Streams: frames out of, and input
// into, the display of a Capability Pack's daemon. It knows nothing of
// the dashboard that shows them or of Docker, which carries its
// connections: it is given a way to connect and returns images.
package viewport

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/net/websocket"
)

// Dial opens a new connection to the stream's port in the sandbox.
type Dial func(ctx context.Context) (io.ReadWriteCloser, error)

// Frame is one picture of the display.
type Frame struct {
	Image image.Image
	// PageWidth and PageHeight are the display's size in the units input
	// positions are given in, which is not the image's size when the
	// stream scales the picture down.
	PageWidth, PageHeight float64
}

// BrowserTab is one of the pages a browser has open, as the browser
// lists it.
type BrowserTab struct {
	// ID is the browser's own name for it.
	ID string
	// Title is what the page calls itself, and Address where it is. Both
	// are the page's words, not the app's.
	Title, Address string
}

// Stream is a `cdp_screencast` Viewport Stream: the screencast of one
// Browser Tab of a browser that speaks the Chrome DevTools Protocol.
type Stream struct {
	// dial and host are how the browser is reached, and tab the ID of
	// the Browser Tab the stream shows.
	dial Dial
	host string
	tab  string

	conn      io.ReadWriteCloser
	ws        *websocket.Conn
	closeOnce sync.Once
	closeErr  error
	frames    chan screencastFrame
	done      chan struct{}
	err       error

	mu     sync.Mutex // guards writes and nextID
	nextID int
	// asked are the commands whose answers are waited for, by their IDs.
	asking sync.Mutex
	asked  map[int]chan answer
	// unacked is the frame last returned by Next. The browser sends the
	// one after it only once this one is acknowledged.
	unacked int
	// behind is whether the browser last said that the Browser Tab is not
	// to be seen: another stands in front of it in its window.
	behind atomic.Bool
}

// answer is what the browser says to a command: its result, or why it
// was not done.
type answer struct {
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// screencastFrame is the Page.screencastFrame event.
type screencastFrame struct {
	Data      string `json:"data"`
	SessionID int    `json:"sessionId"`
	Metadata  struct {
		DeviceWidth  float64 `json:"deviceWidth"`
		DeviceHeight float64 `json:"deviceHeight"`
	} `json:"metadata"`
}

// Size of the frames asked for. The browser scales the page down to fit.
const (
	MaxFrameWidth  = 1280
	MaxFrameHeight = 720
	jpegQuality    = 70
	// maxPayloadBytes bounds a single websocket frame from the browser:
	// large enough for a 1 MiB JSON-escaped selection reply and an encoded
	// screencast frame, small enough to keep a hostile browser from forcing
	// unbounded allocations.
	maxPayloadBytes = 8 << 20
	// Bounds on HTTP responses and untrusted strings from the browser.
	maxHeaderBytes     = 64 << 10
	maxAskBodyBytes    = 1 << 20
	maxListBytes       = 16 << 20
	maxTabs            = 512
	maxTabIDBytes      = 512
	maxTabTitleBytes   = 1024
	maxTabAddressBytes = 8 << 10
	maxErrorRunes      = 256
)

// OpenCDP starts the screencast of one of the browser's Browser Tabs:
// the one whose ID is tab, or the first the browser lists where tab is
// empty. It brings no Browser Tab to the front: one that stands behind
// another in its window draws nothing, which Behind says, until Front
// is asked for. port is the browser's debugging port as the browser
// itself knows it.
func OpenCDP(ctx context.Context, dial Dial, port int, tab string) (*Stream, error) {
	host := browserHost(port)
	tabs, err := browserTabs(ctx, dial, host)
	if err != nil {
		return nil, err
	}
	if len(tabs) == 0 {
		return nil, errors.New("the browser has no Browser Tab open")
	}
	tabID := tabs[0].ID
	if tab != "" {
		// The ID goes into a path: it is one the browser listed, or none.
		if !slices.ContainsFunc(tabs, func(t BrowserTab) bool { return t.ID == tab }) {
			return nil, errors.New("the browser no longer has that Browser Tab")
		}
		tabID = tab
	}
	conn, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	// The browser refuses hosts and origins that could be a web page's:
	// both must be its own loopback address.
	config, err := websocket.NewConfig("ws://"+host+"/devtools/page/"+tabID, "http://"+host)
	if err != nil {
		stop()
		conn.Close()
		return nil, err
	}
	ws, err := websocket.NewClient(config, conn)
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("connecting to the Browser Tab: %w", err)
	}
	ws.MaxPayloadBytes = maxPayloadBytes
	s := &Stream{dial: dial, host: host, tab: tabID, conn: conn, ws: ws, frames: make(chan screencastFrame, 4), done: make(chan struct{}), asked: map[int]chan answer{}}
	go s.read()
	err = s.send("Page.startScreencast", map[string]any{
		"format":        "jpeg",
		"quality":       jpegQuality,
		"maxWidth":      MaxFrameWidth,
		"maxHeight":     MaxFrameHeight,
		"everyNthFrame": 1,
	})
	if err != nil {
		stop()
		s.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !stop() {
		s.Close()
		return nil, ctx.Err()
	}
	return s, nil
}

// Tab is the ID of the Browser Tab the stream shows.
func (s *Stream) Tab() string { return s.tab }

// Behind is whether the Browser Tab the stream shows stands behind
// another in its window, as the browser last said: it draws nothing
// there, and the stream gives no frame until it is in front again.
func (s *Stream) Behind() bool { return s.behind.Load() }

// Front brings the Browser Tab the stream shows to the front of its
// window, which is from then on the window a Browser Tab that is opened
// with no window of its own comes to the front of.
func (s *Stream) Front() error { return s.send("Page.bringToFront", map[string]any{}) }

// Tabs lists a browser's Browser Tabs, in the browser's order: the one
// last used first. port is the browser's debugging port as the browser
// itself knows it.
func Tabs(ctx context.Context, dial Dial, port int) ([]BrowserTab, error) {
	return browserTabs(ctx, dial, browserHost(port))
}

// browserHost is the host a browser is asked under: its own loopback
// address, the only one it answers to, with its debugging port.
func browserHost(port int) string { return fmt.Sprintf("127.0.0.1:%d", port) }

// Navigate sends the Browser Tab the stream shows to an address.
func (s *Stream) Navigate(address string) error {
	return s.send("Page.navigate", map[string]any{"url": address})
}

// CloseTab closes the Browser Tab the stream shows, which ends the
// stream. Its ID is one the browser listed when the stream was opened.
func (s *Stream) CloseTab(ctx context.Context) error {
	return askBrowser(ctx, s.dial, s.host, http.MethodGet, "/json/close/"+s.tab, nil)
}

// Back sends the Browser Tab the stream shows to the address before the
// one it is at in its own history, and Forward to the one after. Where
// its history has none, nothing is sent. The browser is asked for the
// history as long as ctx lasts.
func (s *Stream) Back(ctx context.Context) error { return s.along(ctx, -1) }

// Forward is Back the other way.
func (s *Stream) Forward(ctx context.Context) error { return s.along(ctx, 1) }

// along sends the Browser Tab the stream shows by entries along its
// history.
func (s *Stream) along(ctx context.Context, by int) error {
	var history struct {
		CurrentIndex int `json:"currentIndex"`
		Entries      []struct {
			ID int `json:"id"`
		} `json:"entries"`
	}
	if err := s.ask(ctx, "Page.getNavigationHistory", map[string]any{}, &history); err != nil {
		return err
	}
	to := history.CurrentIndex + by
	if to < 0 || to >= len(history.Entries) {
		return nil
	}
	return s.send("Page.navigateToHistoryEntry", map[string]any{"entryId": history.Entries[to].ID})
}

// Address makes an address of what was typed into an Address Bar: as it
// is where it names its scheme, and otherwise over HTTPS, or over HTTP
// where it is the sandbox's own loopback, which serves no certificate.
func Address(typed string) string {
	typed = strings.TrimSpace(typed)
	if typed == "" {
		return ""
	}
	if scheme, rest, found := strings.Cut(typed, ":"); found && validScheme(scheme) {
		lower := strings.ToLower(scheme)
		if strings.HasPrefix(rest, "//") || lower == "about" || lower == "data" || lower == "view-source" {
			return typed
		}
	}
	host := typed
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	host = strings.Trim(host, "[]")
	if ip, err := netip.ParseAddr(host); host == "localhost" || err == nil && ip.IsLoopback() {
		return "http://" + typed
	}
	return "https://" + typed
}

// The size of the window a new Browser Tab is given: the largest frame
// a stream asks for, so that its frames are the size of its page.
const (
	tabWindowWidth  = MaxFrameWidth
	tabWindowHeight = MaxFrameHeight
)

// NewTab opens a new Browser Tab at an address in the browser, and
// returns its ID. The tab has a window of its own, in the background: a
// browser draws the front tab of each of its windows and no other, so
// that each tab opened here draws whatever the others do, and it takes
// the front of no window from the tab that has it. port is the browser's
// debugging port as the browser itself knows it.
func NewTab(ctx context.Context, dial Dial, port int, address string) (string, error) {
	var opened struct {
		TargetID string `json:"targetId"`
	}
	err := commandBrowser(ctx, dial, browserHost(port), "Target.createTarget", map[string]any{
		"url":        address,
		"newWindow":  true,
		"background": true,
		"width":      tabWindowWidth,
		"height":     tabWindowHeight,
	}, &opened)
	if err != nil {
		return "", err
	}
	if opened.TargetID == "" {
		return "", errors.New("the browser returned no Browser Tab")
	}
	return opened.TargetID, nil
}

// browserSocket is the path under which a browser's own websocket is
// reached, which is no Browser Tab's: what the browser says of itself names it.
const browserSocket = "/devtools/browser/"

// commandBrowser has the browser itself do one command, which is no
// Browser Tab's to do, on a connection of its own, and reads the browser's
// answer into result. It waits for the answer as long as ctx lasts.
func commandBrowser(ctx context.Context, dial Dial, host, method string, params, result any) error {
	var version struct {
		Socket string `json:"webSocketDebuggerUrl"`
	}
	if err := askBrowser(ctx, dial, host, http.MethodGet, "/json/version", &version); err != nil {
		return err
	}
	// The browser's word goes into a path: it is its own websocket's, or
	// nothing is asked there.
	at, err := url.Parse(version.Socket)
	if err != nil || !strings.HasPrefix(at.Path, browserSocket) || strings.Contains(at.Path, "..") || at.RawQuery != "" {
		return errors.New("the browser did not say where it takes commands")
	}
	conn, err := dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	config, err := websocket.NewConfig("ws://"+host+at.Path, "http://"+host)
	if err != nil {
		return err
	}
	ws, err := websocket.NewClient(config, conn)
	if err != nil {
		return fmt.Errorf("connecting to the browser: %w", err)
	}
	ws.MaxPayloadBytes = maxPayloadBytes
	const id = 1
	if err := websocket.JSON.Send(ws, map[string]any{"id": id, "method": method, "params": params}); err != nil {
		return err
	}
	for {
		var msg struct {
			ID int `json:"id"`
			answer
		}
		if err := websocket.JSON.Receive(ws, &msg); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		// What the browser says unasked meanwhile is nobody's here.
		if msg.ID != id {
			continue
		}
		if msg.Error != nil {
			return fmt.Errorf("%s: %s", method, shortError(msg.Error.Message))
		}
		return json.Unmarshal(msg.Result, result)
	}
}

// target is one of the things a browser has open, a page among them, as
// the browser describes it.
type target struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Title string `json:"title"`
	URL   string `json:"url"`
}

// browserTabs lists the browser's Browser Tabs, streaming the JSON so
// one oversized URL or title does not break listing the rest.
func browserTabs(ctx context.Context, dial Dial, host string) ([]BrowserTab, error) {
	var targets []target
	err := fetchBrowser(ctx, dial, host, http.MethodGet, "/json/list", maxListBytes, func(r io.Reader) error {
		var decErr error
		targets, decErr = decodeTargets(r)
		return decErr
	})
	if err != nil {
		return nil, fmt.Errorf("asking the browser for its Browser Tabs: %w", err)
	}
	var tabs []BrowserTab
	for _, t := range targets {
		if t.Type == "page" {
			tabs = append(tabs, BrowserTab{ID: t.ID, Title: cleanTitle(t.Title), Address: t.URL})
		}
	}
	return tabs, nil
}

// askBrowser asks the browser over HTTP, as the protocol has it for what
// is no Browser Tab's own, on a connection of its own, and reads its
// answer into result, where there is one: what it says in words is not
// kept.
func askBrowser(ctx context.Context, dial Dial, host, method, path string, result any) error {
	return fetchBrowser(ctx, dial, host, method, path, maxAskBodyBytes, func(r io.Reader) error {
		body, err := io.ReadAll(io.LimitReader(r, maxAskBodyBytes))
		if err != nil {
			return err
		}
		if result == nil {
			return nil
		}
		return json.Unmarshal(body, result)
	})
}

// capReader bounds bytes read from r across the HTTP headers and body,
// allowing the caller to raise the budget once headers are parsed.
type capReader struct {
	r    io.Reader
	left int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}

func fetchBrowser(ctx context.Context, dial Dial, host, method, path string, maxBody int64, parse func(io.Reader) error) error {
	conn, err := dial(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// The answer is waited for only as long as ctx lasts.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	req, err := http.NewRequest(method, "http://"+host+path, nil)
	if err != nil {
		return err
	}
	req.Close = true
	if err := req.Write(conn); err != nil {
		return err
	}
	limited := &capReader{r: conn, left: maxHeaderBytes}
	res, err := http.ReadResponse(bufio.NewReader(limited), req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	defer res.Body.Close()
	limited.left += maxBody
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
		return fmt.Errorf("the browser answered %s: %s", res.Status, shortError(string(body)))
	}
	if parse == nil {
		return nil
	}
	return parse(io.LimitReader(res.Body, maxBody))
}

// send sends a command. Its answer is not waited for: most commands here
// either have none worth reading or fail by ending the stream.
func (s *Stream) send(method string, params any) error {
	_, err := s.post(method, params, nil)
	return err
}

// post sends a command under an ID of its own, which it returns. The
// browser's answer to it goes to to, where there is one.
func (s *Stream) post(method string, params any, to chan answer) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	if to != nil {
		s.asking.Lock()
		s.asked[s.nextID] = to
		s.asking.Unlock()
	}
	return s.nextID, websocket.JSON.Send(s.ws, map[string]any{"id": s.nextID, "method": method, "params": params})
}

// ask sends a command and reads the browser's answer to it into result,
// for which it waits as long as ctx and the stream last.
func (s *Stream) ask(ctx context.Context, method string, params, result any) error {
	to := make(chan answer, 1)
	id, err := s.post(method, params, to)
	defer func() {
		s.asking.Lock()
		delete(s.asked, id)
		s.asking.Unlock()
	}()
	if err != nil {
		return err
	}
	select {
	case a := <-to:
		if a.Error != nil {
			return fmt.Errorf("%s: %s", method, shortError(a.Error.Message))
		}
		return json.Unmarshal(a.Result, result)
	case <-s.done:
		return fmt.Errorf("the stream ended: %w", s.err)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Stream) read() {
	defer close(s.done)
	for {
		var msg struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			answer
		}
		if err := websocket.JSON.Receive(s.ws, &msg); err != nil {
			s.err = err
			return
		}
		if msg.ID != 0 {
			// An answer, which is its asker's or nobody's. The channel
			// holds the one answer a command has.
			s.asking.Lock()
			to := s.asked[msg.ID]
			delete(s.asked, msg.ID)
			s.asking.Unlock()
			if to != nil {
				select {
				case to <- msg.answer:
				default:
				}
			}
			continue
		}
		if msg.Method == "Page.screencastVisibilityChanged" {
			var said struct {
				Visible bool `json:"visible"`
			}
			if json.Unmarshal(msg.Params, &said) == nil {
				s.behind.Store(!said.Visible)
			}
			continue
		}
		if msg.Method != "Page.screencastFrame" {
			continue
		}
		var f screencastFrame
		if json.Unmarshal(msg.Params, &f) != nil {
			continue
		}
		select {
		case s.frames <- f:
		default:
			// The reader of frames is behind by more than the browser
			// sends unacknowledged; this frame is lost and the next
			// acknowledgement brings a newer one.
		}
	}
}

// Next returns the next frame. Calling it says that the frame before was
// shown: only then does the browser send another, so a stream nobody is
// looking at costs nothing. It blocks until a frame comes, the stream
// ends, or ctx does.
func (s *Stream) Next(ctx context.Context) (Frame, error) {
	if s.unacked != 0 {
		if err := s.send("Page.screencastFrameAck", map[string]any{"sessionId": s.unacked}); err != nil {
			return Frame{}, err
		}
		s.unacked = 0
	}
	for {
		select {
		case f := <-s.frames:
			ackNow := func() error {
				if f.SessionID == 0 {
					return nil
				}
				return s.send("Page.screencastFrameAck", map[string]any{"sessionId": f.SessionID})
			}
			data, err := base64.StdEncoding.DecodeString(f.Data)
			if err != nil {
				if err := ackNow(); err != nil {
					return Frame{}, err
				}
				continue
			}
			cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
			if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > MaxFrameWidth || cfg.Height > MaxFrameHeight {
				if err := ackNow(); err != nil {
					return Frame{}, err
				}
				continue
			}
			img, err := jpeg.Decode(bytes.NewReader(data))
			if err != nil {
				if err := ackNow(); err != nil {
					return Frame{}, err
				}
				continue
			}
			bounds := img.Bounds()
			if bounds.Dx() <= 0 || bounds.Dy() <= 0 || bounds.Dx() > MaxFrameWidth || bounds.Dy() > MaxFrameHeight {
				if err := ackNow(); err != nil {
					return Frame{}, err
				}
				continue
			}
			s.unacked = f.SessionID
			frame := Frame{Image: img, PageWidth: f.Metadata.DeviceWidth, PageHeight: f.Metadata.DeviceHeight}
			if frame.PageWidth <= 0 || frame.PageHeight <= 0 {
				frame.PageWidth, frame.PageHeight = float64(bounds.Dx()), float64(bounds.Dy())
			}
			return frame, nil
		case <-s.done:
			return Frame{}, s.err
		case <-ctx.Done():
			return Frame{}, ctx.Err()
		}
	}
}

// Close ends the stream immediately without waiting behind a blocked
// write on the websocket connection.
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		if s.conn != nil {
			s.closeErr = s.conn.Close()
		} else if s.ws != nil {
			s.closeErr = s.ws.Close()
		}
	})
	return s.closeErr
}

// validScheme reports whether s is a syntactically valid RFC 3986 URI scheme.
func validScheme(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if i == 0 {
			if !letter {
				return false
			}
			continue
		}
		digit := c >= '0' && c <= '9'
		if !letter && !digit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// isBidiControl reports whether r is a Unicode directional formatting code point.
func isBidiControl(r rune) bool {
	return r == 0x061C || r == 0x200E || r == 0x200F ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069)
}

// cleanTitle removes control and bidirectional formatting characters from a
// Browser Tab title.
func cleanTitle(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case unicode.IsControl(r) || isBidiControl(r):
		default:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

// shortError bounds and sanitizes an untrusted error message from the browser.
func shortError(s string) string {
	clean := cleanTitle(s)
	runes := []rune(clean)
	if len(runes) > maxErrorRunes {
		return string(runes[:maxErrorRunes]) + "…"
	}
	return clean
}

// decodeTargets streams a /json/list array of target objects, bounding
// each string field in memory while skipping excess bytes so one large
// URL or unknown field never breaks listing other Browser Tabs.
func decodeTargets(r io.Reader) ([]target, error) {
	br := bufio.NewReader(r)
	if err := expectByte(br, '['); err != nil {
		return nil, err
	}
	if ok, err := tryByte(br, ']'); err != nil {
		return nil, err
	} else if ok {
		return nil, nil
	}
	var out []target
	for {
		if len(out) >= maxTabs {
			if err := skipJSONValue(br, 0); err != nil {
				return nil, err
			}
		} else {
			t, keep, err := readTargetObject(br)
			if err != nil {
				return nil, err
			}
			if keep {
				out = append(out, t)
			}
		}
		b, err := nextNonWS(br)
		if err != nil {
			return nil, err
		}
		if b == ']' {
			return out, nil
		}
		if b != ',' {
			return nil, fmt.Errorf("unexpected %q in target list", b)
		}
	}
}

func readTargetObject(br *bufio.Reader) (target, bool, error) {
	if err := expectByte(br, '{'); err != nil {
		return target{}, false, err
	}
	var t target
	idTruncated := false
	if ok, err := tryByte(br, '}'); err != nil {
		return target{}, false, err
	} else if ok {
		return t, true, nil
	}
	for {
		key, keyTrunc, err := readJSONString(br, 64)
		if err != nil {
			return target{}, false, err
		}
		if err := expectByte(br, ':'); err != nil {
			return target{}, false, err
		}
		peek, err := peekNonWS(br)
		if err != nil {
			return target{}, false, err
		}
		if !keyTrunc && peek == '"' {
			switch key {
			case "id":
				var trunc bool
				t.ID, trunc, err = readJSONString(br, maxTabIDBytes)
				idTruncated = idTruncated || trunc
			case "type":
				t.Type, _, err = readJSONString(br, 64)
			case "title":
				t.Title, _, err = readJSONString(br, maxTabTitleBytes)
			case "url":
				t.URL, _, err = readJSONString(br, maxTabAddressBytes)
			default:
				_, _, err = readJSONString(br, 0)
			}
		} else {
			err = skipJSONValue(br, 0)
		}
		if err != nil {
			return target{}, false, err
		}
		b, err := nextNonWS(br)
		if err != nil {
			return target{}, false, err
		}
		if b == '}' {
			return t, !idTruncated, nil
		}
		if b != ',' {
			return target{}, false, fmt.Errorf("unexpected %q in target object", b)
		}
	}
}

func skipJSONWS(br *bufio.Reader) error {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return err
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return br.UnreadByte()
		}
	}
}

func peekNonWS(br *bufio.Reader) (byte, error) {
	if err := skipJSONWS(br); err != nil {
		return 0, err
	}
	b, err := br.ReadByte()
	if err != nil {
		return 0, err
	}
	return b, br.UnreadByte()
}

func nextNonWS(br *bufio.Reader) (byte, error) {
	if err := skipJSONWS(br); err != nil {
		return 0, err
	}
	return br.ReadByte()
}

func expectByte(br *bufio.Reader, want byte) error {
	b, err := nextNonWS(br)
	if err != nil {
		return err
	}
	if b != want {
		return fmt.Errorf("expected %q, got %q", want, b)
	}
	return nil
}

func tryByte(br *bufio.Reader, want byte) (bool, error) {
	b, err := peekNonWS(br)
	if err != nil {
		return false, err
	}
	if b != want {
		return false, nil
	}
	_, err = br.ReadByte()
	return true, err
}

func readJSONString(br *bufio.Reader, limit int) (string, bool, error) {
	if err := expectByte(br, '"'); err != nil {
		return "", false, err
	}
	var out strings.Builder
	truncated := false
	writeRune := func(r rune) {
		if limit == 0 || truncated {
			truncated = true
			return
		}
		n := utf8.RuneLen(r)
		if n < 0 {
			r = unicode.ReplacementChar
			n = utf8.RuneLen(r)
		}
		if out.Len()+n > limit {
			truncated = true
			return
		}
		out.WriteRune(r)
	}
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", false, err
		}
		if b == '"' {
			return out.String(), truncated, nil
		}
		if b < 0x20 {
			return "", false, errors.New("control character in JSON string")
		}
		if b == '\\' {
			esc, err := br.ReadByte()
			if err != nil {
				return "", false, err
			}
			switch esc {
			case '"', '\\', '/':
				writeRune(rune(esc))
			case 'b':
				writeRune('\b')
			case 'f':
				writeRune('\f')
			case 'n':
				writeRune('\n')
			case 'r':
				writeRune('\r')
			case 't':
				writeRune('\t')
			case 'u':
				r, err := readHex4(br)
				if err != nil {
					return "", false, err
				}
				if r >= 0xD800 && r <= 0xDBFF {
					next, err := br.Peek(2)
					if err == nil && next[0] == '\\' && next[1] == 'u' {
						br.Discard(2)
						r2, err := readHex4(br)
						if err != nil {
							return "", false, err
						}
						if r2 >= 0xDC00 && r2 <= 0xDFFF {
							r = utf16.DecodeRune(r, r2)
						} else {
							writeRune(unicode.ReplacementChar)
							r = r2
						}
					} else {
						r = unicode.ReplacementChar
					}
				} else if r >= 0xDC00 && r <= 0xDFFF {
					r = unicode.ReplacementChar
				}
				writeRune(r)
			default:
				return "", false, fmt.Errorf("invalid JSON escape \\%c", esc)
			}
			continue
		}
		if b < utf8.RuneSelf {
			if limit == 0 || truncated {
				truncated = true
			} else if out.Len()+1 > limit {
				truncated = true
			} else {
				out.WriteByte(b)
			}
			continue
		}
		if err := br.UnreadByte(); err != nil {
			return "", false, err
		}
		r, _, err := br.ReadRune()
		if err != nil {
			return "", false, err
		}
		writeRune(r)
	}
}

func readHex4(br *bufio.Reader) (rune, error) {
	var buf [4]byte
	if _, err := io.ReadFull(br, buf[:]); err != nil {
		return 0, err
	}
	v, err := strconv.ParseUint(string(buf[:]), 16, 16)
	if err != nil {
		return 0, err
	}
	return rune(v), nil
}

func skipJSONValue(br *bufio.Reader, depth int) error {
	if depth > 32 {
		return errors.New("JSON nesting too deep")
	}
	b, err := peekNonWS(br)
	if err != nil {
		return err
	}
	switch b {
	case '"':
		_, _, err := readJSONString(br, 0)
		return err
	case '{':
		br.ReadByte()
		if ok, err := tryByte(br, '}'); err != nil || ok {
			return err
		}
		for {
			if _, _, err := readJSONString(br, 0); err != nil {
				return err
			}
			if err := expectByte(br, ':'); err != nil {
				return err
			}
			if err := skipJSONValue(br, depth+1); err != nil {
				return err
			}
			next, err := nextNonWS(br)
			if err != nil {
				return err
			}
			if next == '}' {
				return nil
			}
			if next != ',' {
				return fmt.Errorf("unexpected %q in JSON object", next)
			}
		}
	case '[':
		br.ReadByte()
		if ok, err := tryByte(br, ']'); err != nil || ok {
			return err
		}
		for {
			if err := skipJSONValue(br, depth+1); err != nil {
				return err
			}
			next, err := nextNonWS(br)
			if err != nil {
				return err
			}
			if next == ']' {
				return nil
			}
			if next != ',' {
				return fmt.Errorf("unexpected %q in JSON array", next)
			}
		}
	case 't':
		return expectLiteral(br, "true")
	case 'f':
		return expectLiteral(br, "false")
	case 'n':
		return expectLiteral(br, "null")
	default:
		if b == '-' || (b >= '0' && b <= '9') {
			return skipJSONNumber(br)
		}
		return fmt.Errorf("unexpected %q in JSON value", b)
	}
}

func expectLiteral(br *bufio.Reader, lit string) error {
	buf := make([]byte, len(lit))
	if _, err := io.ReadFull(br, buf); err != nil {
		return err
	}
	if string(buf) != lit {
		return fmt.Errorf("expected %s, got %q", lit, string(buf))
	}
	return nil
}

func skipJSONNumber(br *bufio.Reader) error {
	read := 0
	for {
		b, err := br.ReadByte()
		if err == io.EOF {
			if read == 0 {
				return io.ErrUnexpectedEOF
			}
			return nil
		}
		if err != nil {
			return err
		}
		if (b >= '0' && b <= '9') || b == '-' || b == '+' || b == '.' || b == 'e' || b == 'E' {
			read++
			continue
		}
		if read == 0 {
			return fmt.Errorf("unexpected %q in JSON number", b)
		}
		return br.UnreadByte()
	}
}
