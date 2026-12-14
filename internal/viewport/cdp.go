// Package viewport reads Viewport Streams: frames out of, and input
// into, the display of a sandbox's Web Test Browser over the Chrome
// DevTools Protocol. It knows nothing of the dashboard that shows them
// or of Docker, which carries its connections: it is given a way to
// connect and returns images.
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
	"time"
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
	// to be seen: another stands in front of it in its window, and
	// behindChanged is signalled whenever that changes.
	behind        atomic.Bool
	behindChanged chan struct{}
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

// Size bounds of the frames asked for. The initial screencast asks for
// DefaultFrameWidth by DefaultFrameHeight; Resize updates both the page's
// viewport metrics and the screencast within Min..Max.
const (
	DefaultFrameWidth  = 1280
	DefaultFrameHeight = 720
	MinFrameWidth      = 320
	MinFrameHeight     = 240
	MaxFrameWidth      = 1920
	MaxFrameHeight     = 1200
	jpegQuality        = 70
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
	s := &Stream{
		dial:          dial,
		host:          host,
		tab:           tabID,
		conn:          conn,
		ws:            ws,
		frames:        make(chan screencastFrame, 4),
		done:          make(chan struct{}),
		asked:         map[int]chan answer{},
		behindChanged: make(chan struct{}, 1),
	}
	go s.read()
	err = s.send("Page.startScreencast", map[string]any{
		"format":        "jpeg",
		"quality":       jpegQuality,
		"maxWidth":      DefaultFrameWidth,
		"maxHeight":     DefaultFrameHeight,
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

// BehindChanged returns a channel signalled whenever Behind changes.
func (s *Stream) BehindChanged() <-chan struct{} { return s.behindChanged }

// Resize sets the Browser Tab's layout viewport and screencast bounds to
// width by height DIPs, clamped to MinFrame..MaxFrame. Closing the stream
// clears Chromium's per-session device metrics override automatically.
func (s *Stream) Resize(width, height int) error {
	w := max(MinFrameWidth, min(MaxFrameWidth, width))
	h := max(MinFrameHeight, min(MaxFrameHeight, height))
	if err := s.send("Emulation.setDeviceMetricsOverride", map[string]any{
		"width":             w,
		"height":            h,
		"deviceScaleFactor": 1,
		"mobile":            false,
	}); err != nil {
		return err
	}
	return s.send("Page.startScreencast", map[string]any{
		"format":        "jpeg",
		"quality":       jpegQuality,
		"maxWidth":      w,
		"maxHeight":     h,
		"everyNthFrame": 1,
	})
}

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

// NewTab opens a new Browser Tab at an address in the browser's single
// window, and returns its ID. port is the browser's debugging port as
// the browser itself knows it.
func NewTab(ctx context.Context, dial Dial, port int, address string) (string, error) {
	var opened struct {
		TargetID string `json:"targetId"`
	}
	err := commandBrowser(ctx, dial, browserHost(port), "Target.createTarget", map[string]any{
		"url": address,
	}, &opened)
	if err != nil {
		return "", err
	}
	if opened.TargetID == "" {
		return "", errors.New("the browser returned no Browser Tab")
	}
	return opened.TargetID, nil
}

// titleRefreshDelays schedules short follow-up Target.getTargets calls on the
// already-open browser websocket after a page targetCreated or
// targetInfoChanged event: Chromium emits targetInfoChanged on navigation
// commit with the URL as an interim title and does not emit another event when
// <title> finishes parsing. Once the schedule finishes without new target
// events, no traffic is sent while idle.
var titleRefreshDelays = []time.Duration{
	150 * time.Millisecond,
	600 * time.Millisecond,
	2 * time.Second,
}

// Browser is a persistent connection to a browser's own DevTools Protocol
// websocket: it receives Browser Tab changes via Target.setDiscoverTargets
// events (with event-triggered Target.getTargets title refreshes on the same
// connection) and opens or closes Browser Tabs without polling or spawning new
// connections.
type Browser struct {
	conn      io.ReadWriteCloser
	ws        *websocket.Conn
	closeOnce sync.Once
	closeErr  error
	done      chan struct{}
	err       error

	mu     sync.Mutex // guards writes and nextID
	nextID int
	asking sync.Mutex
	asked  map[int]chan answer

	tabsMu  sync.Mutex
	tabs    []BrowserTab
	changed chan struct{}
	refresh chan struct{}
}

// OpenBrowser opens a persistent Browser connection on port and enables
// Target.setDiscoverTargets so initial and subsequent Browser Tab changes
// are delivered by NextTabs.
func OpenBrowser(ctx context.Context, dial Dial, port int) (*Browser, error) {
	conn, ws, err := openBrowserSocket(ctx, dial, browserHost(port))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	delays := slices.Clone(titleRefreshDelays)
	b := &Browser{
		conn:    conn,
		ws:      ws,
		done:    make(chan struct{}),
		asked:   map[int]chan answer{},
		changed: make(chan struct{}, 1),
		refresh: make(chan struct{}, 1),
	}
	go b.read()
	var ignored json.RawMessage
	if err := b.ask(ctx, "Target.setDiscoverTargets", map[string]any{"discover": true}, &ignored); err != nil {
		stop()
		b.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	if !stop() {
		b.Close()
		return nil, ctx.Err()
	}
	go b.refreshTitles(delays)
	b.triggerRefresh()
	b.signalChanged()
	return b, nil
}

func (b *Browser) triggerRefresh() {
	select {
	case b.refresh <- struct{}{}:
	default:
	}
}

func (b *Browser) signalChanged() {
	select {
	case b.changed <- struct{}{}:
	default:
	}
}

func (b *Browser) snapshot() []BrowserTab {
	b.tabsMu.Lock()
	defer b.tabsMu.Unlock()
	return slices.Clone(b.tabs)
}

// NextTabs waits for the initial Browser Tab list or a subsequent change,
// or until the browser connection ends or ctx is done.
func (b *Browser) NextTabs(ctx context.Context) ([]BrowserTab, error) {
	select {
	case <-b.changed:
		return b.snapshot(), nil
	case <-b.done:
		return nil, b.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// NewTab opens a new Browser Tab at address in the browser's single window
// and returns its ID.
func (b *Browser) NewTab(ctx context.Context, address string) (string, error) {
	var opened struct {
		TargetID string `json:"targetId"`
	}
	if err := b.ask(ctx, "Target.createTarget", map[string]any{"url": address}, &opened); err != nil {
		return "", err
	}
	if opened.TargetID == "" {
		return "", errors.New("the browser returned no Browser Tab")
	}
	return opened.TargetID, nil
}

// CloseTab closes the Browser Tab with tabID.
func (b *Browser) CloseTab(ctx context.Context, tabID string) error {
	if tabID == "" || len(tabID) > maxTabIDBytes {
		return errors.New("invalid Browser Tab ID")
	}
	var closed struct {
		Success bool `json:"success"`
	}
	return b.ask(ctx, "Target.closeTarget", map[string]any{"targetId": tabID}, &closed)
}

// Close ends the browser connection immediately without waiting behind a
// blocked write.
func (b *Browser) Close() error {
	b.closeOnce.Do(func() {
		if b.conn != nil {
			b.closeErr = b.conn.Close()
		} else if b.ws != nil {
			b.closeErr = b.ws.Close()
		}
	})
	return b.closeErr
}

func (b *Browser) post(method string, params any, to chan answer) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextID++
	if to != nil {
		b.asking.Lock()
		b.asked[b.nextID] = to
		b.asking.Unlock()
	}
	return b.nextID, websocket.JSON.Send(b.ws, map[string]any{"id": b.nextID, "method": method, "params": params})
}

func (b *Browser) ask(ctx context.Context, method string, params, result any) error {
	to := make(chan answer, 1)
	id, err := b.post(method, params, to)
	defer func() {
		b.asking.Lock()
		delete(b.asked, id)
		b.asking.Unlock()
	}()
	if err != nil {
		return err
	}
	select {
	case a := <-to:
		if a.Error != nil {
			return fmt.Errorf("%s: %s", method, shortError(a.Error.Message))
		}
		if result == nil || len(a.Result) == 0 {
			return nil
		}
		return json.Unmarshal(a.Result, result)
	case <-b.done:
		return fmt.Errorf("the browser connection ended: %w", b.err)
	case <-ctx.Done():
		return ctx.Err()
	}
}

type targetInfo struct {
	TargetID string `json:"targetId"`
	Type     string `json:"type"`
	Title    string `json:"title"`
	URL      string `json:"url"`
}

type targetInfoEvent struct {
	TargetInfo targetInfo `json:"targetInfo"`
}

func (b *Browser) refreshTitles(delays []time.Duration) {
	if len(delays) == 0 {
		return
	}
	for {
		select {
		case <-b.refresh:
		case <-b.done:
			return
		}
		for i := 0; i < len(delays); {
			timer := time.NewTimer(delays[i])
			select {
			case <-timer.C:
				b.syncTargets()
				i++
			case <-b.refresh:
				timer.Stop()
				i = 0
			case <-b.done:
				timer.Stop()
				return
			}
		}
	}
}

func (b *Browser) syncTargets() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var res struct {
		TargetInfos []targetInfo `json:"targetInfos"`
	}
	if err := b.ask(ctx, "Target.getTargets", map[string]any{}, &res); err != nil {
		return
	}
	present := make(map[string]BrowserTab, len(res.TargetInfos))
	var order []string
	for _, info := range res.TargetInfos {
		if info.Type != "page" || info.TargetID == "" || len(info.TargetID) > maxTabIDBytes {
			continue
		}
		if _, dup := present[info.TargetID]; !dup {
			order = append(order, info.TargetID)
		}
		present[info.TargetID] = BrowserTab{
			ID:      info.TargetID,
			Title:   cleanTitle(truncateUTF8(info.Title, maxTabTitleBytes)),
			Address: truncateUTF8(info.URL, maxTabAddressBytes),
		}
	}
	b.tabsMu.Lock()
	next := make([]BrowserTab, 0, len(present))
	for _, existing := range b.tabs {
		if updated, ok := present[existing.ID]; ok {
			next = append(next, updated)
			delete(present, existing.ID)
		}
	}
	for _, id := range order {
		if added, ok := present[id]; ok && len(next) < maxTabs {
			next = append(next, added)
		}
	}
	changed := !slices.Equal(b.tabs, next)
	if changed {
		b.tabs = next
	}
	b.tabsMu.Unlock()
	if changed {
		b.signalChanged()
	}
}

func (b *Browser) read() {
	defer close(b.done)
	for {
		var msg struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
			answer
		}
		if err := websocket.JSON.Receive(b.ws, &msg); err != nil {
			b.err = err
			return
		}
		if msg.ID != 0 {
			b.asking.Lock()
			to := b.asked[msg.ID]
			delete(b.asked, msg.ID)
			b.asking.Unlock()
			if to != nil {
				select {
				case to <- msg.answer:
				default:
				}
			}
			continue
		}
		switch msg.Method {
		case "Target.targetCreated", "Target.targetInfoChanged":
			var ev targetInfoEvent
			if json.Unmarshal(msg.Params, &ev) != nil {
				continue
			}
			info := ev.TargetInfo
			if info.TargetID == "" || len(info.TargetID) > maxTabIDBytes {
				continue
			}
			b.upsertTarget(info.TargetID, info.Type, info.Title, info.URL)
			if info.Type == "page" {
				b.triggerRefresh()
			}
		case "Target.targetDestroyed":
			var ev struct {
				TargetID string `json:"targetId"`
			}
			if json.Unmarshal(msg.Params, &ev) != nil || ev.TargetID == "" {
				continue
			}
			b.removeTarget(ev.TargetID)
		}
	}
}

func (b *Browser) upsertTarget(id, typ, title, addr string) {
	b.tabsMu.Lock()
	idx := slices.IndexFunc(b.tabs, func(t BrowserTab) bool { return t.ID == id })
	changed := false
	if typ != "page" {
		if idx >= 0 {
			b.tabs = slices.Delete(b.tabs, idx, idx+1)
			changed = true
		}
	} else {
		tab := BrowserTab{
			ID:      id,
			Title:   cleanTitle(truncateUTF8(title, maxTabTitleBytes)),
			Address: truncateUTF8(addr, maxTabAddressBytes),
		}
		if idx >= 0 {
			if b.tabs[idx] != tab {
				b.tabs[idx] = tab
				changed = true
			}
		} else if len(b.tabs) < maxTabs {
			b.tabs = append(b.tabs, tab)
			changed = true
		}
	}
	b.tabsMu.Unlock()
	if changed {
		b.signalChanged()
	}
}

func (b *Browser) removeTarget(id string) {
	b.tabsMu.Lock()
	idx := slices.IndexFunc(b.tabs, func(t BrowserTab) bool { return t.ID == id })
	changed := false
	if idx >= 0 {
		b.tabs = slices.Delete(b.tabs, idx, idx+1)
		changed = true
	}
	b.tabsMu.Unlock()
	if changed {
		b.signalChanged()
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "")
}

// browserSocket is the path under which a browser's own websocket is
// reached, which is no Browser Tab's: what the browser says of itself names it.
const browserSocket = "/devtools/browser/"

func openBrowserSocket(ctx context.Context, dial Dial, host string) (io.ReadWriteCloser, *websocket.Conn, error) {
	var version struct {
		Socket string `json:"webSocketDebuggerUrl"`
	}
	if err := askBrowser(ctx, dial, host, http.MethodGet, "/json/version", &version); err != nil {
		return nil, nil, err
	}
	// The browser's word goes into a path: it is its own websocket's, or
	// nothing is asked there.
	at, err := url.Parse(version.Socket)
	if err != nil || !strings.HasPrefix(at.Path, browserSocket) || strings.Contains(at.Path, "..") || at.RawQuery != "" {
		return nil, nil, errors.New("the browser did not say where it takes commands")
	}
	conn, err := dial(ctx)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	config, err := websocket.NewConfig("ws://"+host+at.Path, "http://"+host)
	if err != nil {
		stop()
		conn.Close()
		return nil, nil, err
	}
	ws, err := websocket.NewClient(config, conn)
	if err != nil {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, fmt.Errorf("connecting to the browser: %w", err)
	}
	if !stop() {
		conn.Close()
		return nil, nil, ctx.Err()
	}
	ws.MaxPayloadBytes = maxPayloadBytes
	return conn, ws, nil
}

// commandBrowser has the browser itself do one command, which is no
// Browser Tab's to do, on a connection of its own, and reads the browser's
// answer into result. It waits for the answer as long as ctx lasts.
func commandBrowser(ctx context.Context, dial Dial, host, method string, params, result any) error {
	conn, ws, err := openBrowserSocket(ctx, dial, host)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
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
				now := !said.Visible
				if s.behind.Swap(now) != now {
					select {
					case s.behindChanged <- struct{}{}:
					default:
					}
				}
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
