//go:build integration

package integration

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
	"zeolite/internal/viewport"
)

// clickPage is a page that reports where it was clicked, what was typed
// into it and what an input method composed there, to the server it
// came from.
const clickPage = `<!doctype html><title>click target</title>
<body style="margin:0;background:#246"><input id=i autofocus style="position:absolute;left:40px;top:300px">
<script>
const gl = document.createElement("canvas").getContext("webgl");
fetch("/webgl/" + (gl ? "ok" : "none"));
document.addEventListener("click", e => fetch("/clicked/" + e.clientX + "/" + e.clientY));
document.getElementById("i").addEventListener("input", e => fetch("/typed/" + encodeURIComponent(e.target.value)));
document.getElementById("i").addEventListener("compositionupdate", e => fetch("/composed/" + encodeURIComponent(e.data)));
</script>`

func TestWebTestBrowserViewport(t *testing.T) {
	catalog, err := pack.NewCatalog()
	if err != nil {
		t.Fatal(err)
	}
	enabled := catalog.Enabled(sandbox.Config{Packs: []string{"web-test-browser"}})
	if len(enabled) != 1 {
		t.Fatal("no web-test-browser pack")
	}
	browser := enabled[0]
	cfg := lockedConfig("browser", "Browser")
	cfg.Packs = []string{browser.Name}
	start(t, cfg, []pack.Manifest{browser}, nil)

	// The supervisor reports the pack's daemon ready once Chromium
	// accepts connections on its debugging port.
	waitFor(t, 60*time.Second, "Chromium to be ready", func() bool {
		w, _ := updates.workstationOf(cfg.ID)
		return len(w.Daemons) == 1 && w.Daemons[0].Pack == browser.Name && w.Daemons[0].Ready
	})
	// The workstation says how much memory it has in use, and how much it
	// may have, which is what its Setup gives it: the browser's control is
	// dimmed by these, and must not be for want of them.
	limit := uint64(cfg.Resources.MemoryMB) << 20
	waitFor(t, 30*time.Second, "the workstation to say what memory it has in use", func() bool {
		w, _ := updates.workstationOf(cfg.ID)
		return w.MemoryLimit == limit && w.MemoryUsed > 0 && w.MemoryUsed < limit
	})
	if w, _ := updates.workstationOf(cfg.ID); true {
		t.Logf("with Chromium ready the workstation has %d MB in use of %d MB", w.MemoryUsed>>20, w.MemoryLimit>>20)
	}
	if out, _ := inSandbox(cfg.ID, `cat "$OPENCODE_CONFIG" ~/.claude.json ~/.codex/config.toml`); strings.Count(out, "browser") < 3 || strings.Count(out, "mcp-bridge") < 3 {
		t.Errorf("the agents' MCP registries do not start the pack's server through the bridge:\n%s", out)
	}

	// A page served in the sandbox, in place of the blank one.
	script := `mkdir -p /workspace/site && cat > /workspace/site/index.html <<'PAGE'
` + clickPage + `
PAGE
cd /workspace/site && (python3 -m http.server 8000 --bind 127.0.0.1 > /workspace/server.log 2>&1 &)
sleep 1
old=$(curl -s http://127.0.0.1:9222/json/list | python3 -c 'import json,sys; print(" ".join(t["id"] for t in json.load(sys.stdin) if t["type"]=="page"))')
curl -s -X PUT 'http://127.0.0.1:9222/json/new?http://127.0.0.1:8000/' > /dev/null
for id in $old; do curl -s "http://127.0.0.1:9222/json/close/$id" > /dev/null; done
sleep 1; curl -s http://127.0.0.1:9222/json/list | python3 -c 'import json,sys; print([t["url"] for t in json.load(sys.stdin) if t["type"]=="page"])'`
	if out, code := inSandbox(cfg.ID, script); code != 0 || !strings.Contains(out, "http://127.0.0.1:8000/") {
		t.Fatalf("opening the test page: %s", out)
	}

	// The browser calls itself what it would with a window, by its own
	// version: nothing in its User-Agent says that it has none.
	if out, _ := inSandbox(cfg.ID, `curl -s http://127.0.0.1:9222/json/version`); !strings.Contains(out, "(KHTML, like Gecko) Chrome/") || strings.Contains(out, "Headless") {
		t.Errorf("the browser calls itself:\n%s", out)
	}

	// WebGL still works via SwiftShader even with --disable-gpu-compositing.
	waitFor(t, 10*time.Second, "the test page to report WebGL status", func() bool {
		log, _ := inSandbox(cfg.ID, "cat /workspace/server.log")
		return strings.Contains(log, "GET /webgl/")
	})
	if log, _ := inSandbox(cfg.ID, "cat /workspace/server.log"); !strings.Contains(log, "GET /webgl/ok ") {
		t.Errorf("WebGL unavailable under --disable-gpu-compositing:\n%s", log)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		return orch.DialWorkstation(ctx, cfg.ID, browser.ViewportStream.Port)
	}
	bconn, err := viewport.OpenBrowser(ctx, dial, browser.ViewportStream.Port)
	if err != nil {
		t.Fatalf("opening persistent Browser connection: %v", err)
	}
	defer bconn.Close()
	initTabs, err := bconn.NextTabs(ctx)
	if err != nil || len(initTabs) != 1 || initTabs[0].Address != "http://127.0.0.1:8000/" {
		t.Fatalf("initial NextTabs = %+v (%v)", initTabs, err)
	}
	stream, err := viewport.OpenCDP(ctx, dial, browser.ViewportStream.Port, "")
	if err != nil {
		t.Fatalf("opening the Viewport Stream: %v", err)
	}
	defer stream.Close()
	// listed are the browser's Browser Tabs as it lists them now.
	listed := func() ([]viewport.BrowserTab, error) {
		return viewport.Tabs(ctx, dial, browser.ViewportStream.Port)
	}

	frame, err := stream.Next(ctx)
	if err != nil {
		t.Fatalf("the first frame: %v", err)
	}
	if b := frame.Image.Bounds(); b.Dx() < 320 || b.Dx() > viewport.MaxFrameWidth || b.Dy() > viewport.MaxFrameHeight {
		t.Errorf("a frame of %v", b)
	}
	if frame.PageWidth < 320 || frame.PageHeight < 200 {
		t.Errorf("the page measures %vx%v", frame.PageWidth, frame.PageHeight)
	}
	// The page is a solid colour: the frame shows the page, not a blank.
	r, g, b, _ := frame.Image.At(frame.Image.Bounds().Dx()-10, 10).RGBA()
	if !(b > r && b > g) {
		t.Errorf("the frame's corner is rgb(%d,%d,%d), not the page's blue", r>>8, g>>8, b>>8)
	}

	// A click and typed text reach the page where they were aimed.
	stream.Pointer(viewport.PointerPressed, 200, 120, 0, 1, 0)
	stream.Pointer(viewport.PointerReleased, 200, 120, 0, 1, 0)
	stream.Pointer(viewport.PointerPressed, 60, 310, 0, 1, 0)
	stream.Pointer(viewport.PointerReleased, 60, 310, 0, 1, 0)
	stream.Text("你好 viewport")
	waitFor(t, 10*time.Second, "the page to report the click and the text", func() bool {
		log, _ := inSandbox(cfg.ID, "cat /workspace/server.log")
		return strings.Contains(log, "GET /clicked/200/120") && strings.Contains(log, "GET /typed/%E4%BD%A0%E5%A5%BD%20viewport")
	})

	// What an input method composes shows in the field as it is
	// composed; its end leaves nothing of it, and what is committed
	// stands after what was typed before.
	stream.Compose("ni hao", 6)
	waitFor(t, 10*time.Second, "the page to report the composition", func() bool {
		log, _ := inSandbox(cfg.ID, "cat /workspace/server.log")
		return strings.Contains(log, "GET /composed/ni%20hao ") && strings.Contains(log, "GET /typed/%E4%BD%A0%E5%A5%BD%20viewportni%20hao ")
	})
	stream.Compose("", 0)
	stream.Text("好")
	waitFor(t, 10*time.Second, "the page to report what was committed", func() bool {
		log, _ := inSandbox(cfg.ID, "cat /workspace/server.log")
		return strings.Contains(log, "GET /typed/%E4%BD%A0%E5%A5%BD%20viewport%E5%A5%BD ")
	})

	// Select All selects what the field holds, and the selection is
	// that text; a cut leaves the field empty.
	stream.Edit(viewport.EditSelectAll)
	waitFor(t, 10*time.Second, "the field's text to be selected", func() bool {
		text, err := stream.Selection(ctx)
		return err == nil && text == "你好 viewport好"
	})
	stream.Edit(viewport.EditCut)
	waitFor(t, 10*time.Second, "the page to report the cut", func() bool {
		log, _ := inSandbox(cfg.ID, "cat /workspace/server.log")
		return strings.Contains(log, "GET /typed/ ")
	})
	if text, err := stream.Selection(ctx); err != nil || text != "" {
		t.Errorf("after a cut the selection is %q (%v)", text, err)
	}

	// More frames come as they are asked for.
	for i := 0; i < 3; i++ {
		stream.Pointer(viewport.PointerMoved, float64(100+i*40), 200, -1, 0, 0)
		if _, err := stream.Next(ctx); err != nil {
			t.Fatalf("frame %d: %v", i+2, err)
		}
	}

	// The browser's one Browser Tab is the page, by its own title and
	// its address, and the stream shows it.
	tabs, err := listed()
	if err != nil || len(tabs) != 1 || tabs[0].Title != "click target" || tabs[0].Address != "http://127.0.0.1:8000/" || tabs[0].ID != stream.Tab() {
		t.Fatalf("the Browser Tabs are %+v (%v), and the stream shows %q", tabs, err, stream.Tab())
	}

	// An address typed without its scheme is the sandbox's own loopback
	// over HTTP, and the Browser Tab shown goes there: a red page.
	if out, code := inSandbox(cfg.ID, `cd /workspace/site && echo '<!doctype html><title>second</title><body style="margin:0;background:#c22">' > second.html && echo '<!doctype html><title>third</title><body style="margin:0;background:#2a4">' > third.html`); code != 0 {
		t.Fatal(out)
	}
	if err := stream.Navigate(viewport.Address("127.0.0.1:8000/second.html")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 10*time.Second, "the browser to list the address the Browser Tab was sent to", func() bool {
		tabs, err := listed()
		return err == nil && len(tabs) == 1 && tabs[0].Address == "http://127.0.0.1:8000/second.html" && tabs[0].Title == "second"
	})
	// corner is the colour of a frame's corner, once frames of that
	// colour come.
	corner := func(s *viewport.Stream, what string, is func(r, g, b uint32) bool) {
		t.Helper()
		var r, g, b uint32
		for range 20 {
			frame, err := s.Next(ctx)
			if err != nil {
				t.Fatalf("a frame of %s: %v", what, err)
			}
			if r, g, b, _ = frame.Image.At(frame.Image.Bounds().Dx()-10, 10).RGBA(); is(r, g, b) {
				return
			}
			s.Pointer(viewport.PointerMoved, 300, 200, -1, 0, 0)
		}
		t.Errorf("the frames of %s have a corner of rgb(%d,%d,%d)", what, r>>8, g>>8, b>>8)
	}
	corner(stream, "the page the Browser Tab was sent to", func(r, g, b uint32) bool { return r > g && r > b })

	// Back is the page it came from, and Forward the red page again;
	// at the end of its history Forward leaves the Browser Tab there.
	lists := func(what, address, title string) {
		t.Helper()
		waitFor(t, 10*time.Second, what, func() bool {
			tabs, err := listed()
			return err == nil && len(tabs) == 1 && tabs[0].Address == address && tabs[0].Title == title
		})
	}
	if err := stream.Back(ctx); err != nil {
		t.Fatalf("Back: %v", err)
	}
	lists("the browser to list the page before", "http://127.0.0.1:8000/", "click target")
	corner(stream, "the page before", func(r, g, b uint32) bool { return b > r && b > g })
	if err := stream.Back(ctx); err != nil {
		t.Fatalf("Back at the start of the history: %v", err)
	}
	if err := stream.Forward(ctx); err != nil {
		t.Fatalf("Forward: %v", err)
	}
	lists("the browser to list the page after", "http://127.0.0.1:8000/second.html", "second")
	if err := stream.Forward(ctx); err != nil {
		t.Fatalf("Forward at the end of the history: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	lists("the Browser Tab to stay at the end of its history", "http://127.0.0.1:8000/second.html", "second")
	corner(stream, "the page after", func(r, g, b uint32) bool { return r > g && r > b })

	// Responsive Resize updates the layout viewport and screencast dimensions.
	if err := stream.Resize(960, 600); err != nil {
		t.Fatalf("stream.Resize(960, 600): %v", err)
	}
	resized := false
	for range 15 {
		f, err := stream.Next(ctx)
		if err != nil {
			t.Fatalf("waiting for resized frame: %v", err)
		}
		if b := f.Image.Bounds(); b.Dx() == 960 && b.Dy() == 600 && f.PageWidth == 960 && f.PageHeight == 600 {
			resized = true
			break
		}
		stream.Pointer(viewport.PointerMoved, 120, 120, -1, 0, 0)
	}
	if !resized {
		t.Errorf("stream.Resize(960, 600) did not yield a 960x600 frame")
	}

	// A second Browser Tab, a green page, opened via the persistent Browser
	// connection at an address with escapes of its own: NextTabs pushes the
	// 2-tab update without polling.
	const linked = "http://127.0.0.1:8000/third.html?redirect_uri=http%3A%2F%2Flocalhost%3A8085%2Fcallback&scope=a%20b+c#state"
	opened, err := bconn.NewTab(ctx, linked)
	if err != nil || opened == "" {
		t.Fatalf("the Browser Tab opened at %s is %q (%v)", linked, opened, err)
	}
	var third, second string
	for {
		tabs, err := bconn.NextTabs(ctx)
		if err != nil {
			t.Fatalf("NextTabs waiting for second Browser Tab: %v", err)
		}
		third, second = "", ""
		for _, tab := range tabs {
			switch tab.Title {
			case "third":
				if tab.Address == linked {
					third = tab.ID
				}
			case "second":
				second = tab.ID
			}
		}
		if len(tabs) == 2 && third == opened && second == stream.Tab() {
			break
		}
	}
	other, err := viewport.OpenCDP(ctx, dial, browser.ViewportStream.Port, third)
	if err != nil {
		t.Fatalf("opening the Viewport Stream of the second Browser Tab: %v", err)
	}
	defer other.Close()
	if other.Tab() != third {
		t.Errorf("the stream asked for %s shows %s", third, other.Tab())
	}
	if err := other.Front(); err != nil {
		t.Fatalf("other.Front: %v", err)
	}
	corner(other, "the second Browser Tab", func(r, g, b uint32) bool { return g > r && g > b })
	// And back: in the single Chromium window, bringing the first tab to front
	// shows the red page still.
	back, err := viewport.OpenCDP(ctx, dial, browser.ViewportStream.Port, second)
	if err != nil {
		t.Fatalf("opening the Viewport Stream of the first Browser Tab again: %v", err)
	}
	defer back.Close()
	if err := back.Front(); err != nil {
		t.Fatalf("back.Front: %v", err)
	}
	corner(back, "the first Browser Tab, chosen again", func(r, g, b uint32) bool { return r > g && r > b })
	// Close the second Browser Tab on the persistent Browser connection:
	// NextTabs delivers the 1-tab update and the first tab keeps navigating.
	if err := bconn.CloseTab(ctx, third); err != nil {
		t.Fatalf("closing the second Browser Tab: %v", err)
	}
	for {
		tabs, err := bconn.NextTabs(ctx)
		if err != nil {
			t.Fatalf("NextTabs waiting for tab close: %v", err)
		}
		if len(tabs) == 1 && tabs[0].ID == second {
			break
		}
	}
	if err := back.Navigate("http://127.0.0.1:8000/third.html"); err != nil {
		t.Fatal(err)
	}
	corner(back, "the first Browser Tab, sent to another page once the second was closed", func(r, g, b uint32) bool { return g > r && g > b })
	if s, err := viewport.OpenCDP(ctx, dial, browser.ViewportStream.Port, "no-such-tab"); err == nil {
		s.Close()
		t.Error("a stream was opened on a Browser Tab the browser does not have")
	}
}

// movingPage is a page that changes colour ten times a second, so that a
// Browser Tab that draws gives frames without being touched, and that
// reports what is typed into it to the server it came from, under the
// name it was opened by.
const movingPage = `<!doctype html><title>moving</title>
<body style="margin:0"><input id=i autofocus>
<script>
let n = 0;
setInterval(() => { n++; document.body.style.background = n % 2 ? "#c22" : "#2a4"; }, 100);
document.getElementById("i").addEventListener("input", e => fetch("/typed/" + location.search.slice(1) + "/" + encodeURIComponent(e.target.value)));
</script>`

// The app opens every Browser Tab in Chromium's single window so non-front
// tabs are natively hidden and throttled to ~0% CPU instead of rendering in
// parallel windows. Only the front tab draws; every background tab reports
// Behind() == true and emits no frames (including when playwright-mcp opens a
// new tab) until Front() brings it forward.
func TestBackgroundTabsStandBehindAndDrawNothingUntilFronted(t *testing.T) {
	catalog, err := pack.NewCatalog()
	if err != nil {
		t.Fatal(err)
	}
	enabled := catalog.Enabled(sandbox.Config{Packs: []string{"web-test-browser"}})
	if len(enabled) != 1 {
		t.Fatal("no web-test-browser pack")
	}
	browser := enabled[0]
	cfg := lockedConfig("tabs", "Tabs")
	cfg.Packs = []string{browser.Name}
	start(t, cfg, []pack.Manifest{browser}, nil)
	waitFor(t, 60*time.Second, "Chromium to be ready", func() bool {
		w, _ := updates.workstationOf(cfg.ID)
		return len(w.Daemons) == 1 && w.Daemons[0].Pack == browser.Name && w.Daemons[0].Ready
	})
	script := `mkdir -p /workspace/site && cat > /workspace/site/index.html <<'PAGE'
` + movingPage + `
PAGE
cd /workspace/site && (python3 -m http.server 8000 --bind 127.0.0.1 > /workspace/server.log 2>&1 &)
sleep 1; curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/`
	if out, code := inSandbox(cfg.ID, script); code != 0 || !strings.HasSuffix(trimmed(out), "200") {
		t.Fatalf("serving the test page: %s", out)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	port := browser.ViewportStream.Port
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		return orch.DialWorkstation(ctx, cfg.ID, port)
	}
	const page = "http://127.0.0.1:8000/?"
	open := func(name string) *viewport.Stream {
		t.Helper()
		tab, err := viewport.NewTab(ctx, dial, port, page+name)
		if err != nil {
			t.Fatalf("opening Browser Tab %s: %v", name, err)
		}
		s, err := viewport.OpenCDP(ctx, dial, port, tab)
		if err != nil {
			t.Fatalf("opening stream of Browser Tab %s: %v", name, err)
		}
		t.Cleanup(func() { s.Close() })
		return s
	}
	frames := func(d time.Duration, streams ...*viewport.Stream) []int {
		t.Helper()
		counts := make([]int, len(streams))
		until, stop := context.WithTimeout(ctx, d)
		defer stop()
		done := make(chan struct{})
		for i, s := range streams {
			go func() {
				defer func() { done <- struct{}{} }()
				for {
					if _, err := s.Next(until); err != nil {
						return
					}
					counts[i]++
				}
			}()
		}
		for range streams {
			<-done
		}
		return counts
	}
	behind := func(what string, s *viewport.Stream, want bool) {
		t.Helper()
		waitFor(t, 10*time.Second, what, func() bool { return s.Behind() == want })
	}

	first, err := viewport.OpenCDP(ctx, dial, port, "")
	if err != nil {
		t.Fatalf("opening the browser's first Browser Tab: %v", err)
	}
	defer first.Close()
	if err := first.Navigate(page + "first"); err != nil {
		t.Fatal(err)
	}

	// Opening a and then b in the single Chromium window leaves first and a
	// behind while only b draws.
	a := open("a")
	behind("first behind after opening a", first, true)
	b := open("b")
	behind("a behind after opening b", a, true)
	behind("b in front", b, false)

	// Drain any single frame buffered before visibility flipped, then count.
	_ = frames(300*time.Millisecond, first, a)
	counts := frames(2*time.Second, first, a, b)
	t.Logf("single-window frames in 2s: first=%d a=%d b=%d", counts[0], counts[1], counts[2])
	if counts[0] != 0 || counts[1] != 0 || counts[2] < 7 {
		t.Errorf("expected only front tab b to draw (first=%d a=%d b=%d)", counts[0], counts[1], counts[2])
	}

	// Opening a tab via playwright-mcp puts b behind too until Front() is called.
	calls := `'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"browser_tabs","arguments":{"action":"new"}}}'`
	agent := make(chan string, 1)
	go func() {
		out, _ := inSandbox(cfg.ID, `(printf '%s\n' `+calls+`; sleep 6) | timeout 30 playwright-mcp --cdp-endpoint http://127.0.0.1:9222 2>&1 | tail -c 600`)
		agent <- out
	}()
	behind("b behind after playwright-mcp opens a tab", b, true)
	_ = frames(300*time.Millisecond, b)
	if c := frames(2*time.Second, first, a, b); c[0] != 0 || c[1] != 0 || c[2] != 0 {
		t.Errorf("background tabs drew while playwright-mcp tab was in front: %v", c)
	}
	if said := <-agent; !strings.Contains(said, "(current)") {
		t.Errorf("playwright-mcp did not open a Browser Tab: %s", said)
	}

	// Bringing a forward restores its frames while keeping b and first behind.
	if err := a.Front(); err != nil {
		t.Fatal(err)
	}
	behind("a in front after Front()", a, false)
	if c := frames(2*time.Second, first, a, b); c[0] != 0 || c[1] < 7 || c[2] != 0 {
		t.Errorf("after Front() on a, frames in 2s = %v (want only a >= 7)", c)
	}
}
