package dashboard

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/egoist/mygo/plugins/terminal"
	"github.com/egoist/mygo/transfer"
	"github.com/egoist/mygo/ui"

	"zeolite/internal/sandbox"
)

// The Kitty graphics protocol lets a program name a
// file for the terminal to read (t=f), or to read and delete (t=t). The
// terminal is the app's, on this Mac: a program in a sandbox must get
// the same refusal for a file that is there and one that is not, and
// the app must delete nothing.
func TestASessionsProgramNamesNoFileOfThisMac(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.runs("s1")
	conn := h.connOf("s1", 0)
	screen := h.d.view("s1").panes[0].session.term
	dir := t.TempDir()
	there := filepath.Join(dir, "there.rgb")
	if err := os.WriteFile(there, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing.rgb")
	temp := filepath.Join(dir, "tty-graphics-protocol-image.rgb")
	if err := os.WriteFile(temp, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	ask := func(mark, sequence string) string {
		t.Helper()
		before, _ := conn.state()
		conn.shell.Write([]byte(sequence + mark + "$ "))
		h.settle("what follows the sequence to be printed", func() bool { return strings.Contains(screen.Text(), mark+"$") })
		h.settle("the terminal's graphics reply", func() bool {
			now, _ := conn.state()
			return len(now) > len(before)
		})
		now, _ := conn.state()
		return strings.TrimPrefix(now, before)
	}
	saidThere := ask("one", "\x1b_Ga=q,i=1,f=24,s=1,v=1,t=f;"+b64(there)+"\x1b\\")
	saidMissing := ask("two", "\x1b_Ga=q,i=1,f=24,s=1,v=1,t=f;"+b64(missing)+"\x1b\\")
	t.Logf("a file that is there: %q; a file that is not: %q", saidThere, saidMissing)
	if saidThere != saidMissing {
		t.Errorf("a program in a Terminal Session learns whether a file of this Mac is there: %q against %q", saidThere, saidMissing)
	}
	if strings.Contains(saidThere, "OK") {
		t.Errorf("the app read a file of this Mac that a program in a Terminal Session named")
	}
	saidTemp := ask("three", "\x1b_Ga=q,i=2,f=24,s=1,v=1,t=t;"+b64(temp)+"\x1b\\")
	t.Logf("a temporary file: %q", saidTemp)
	if _, err := os.Stat(temp); err != nil {
		t.Errorf("the app deleted a file of this Mac that a program in a Terminal Session named: %v", err)
	}
}

// OSC 52 clipboard writes are allowed so agent TUIs can copy selections to
// this Mac's clipboard directly, while OSC 52 clipboard reads remain refused.
func TestASessionsProgramWritesClipboardViaOSC52AndReadsNothing(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.runs("s1")
	conn := h.connOf("s1", 0)
	screen := h.d.view("s1").panes[0].session.term
	conn.shell.Write([]byte("ready$ "))
	h.settle("the prompt to be printed", func() bool { return strings.Contains(screen.Text(), "ready$") })

	conn.shell.Write([]byte("\x1b]52;c;" + base64.StdEncoding.EncodeToString([]byte("copied from tui")) + "\x07wrote$ "))
	h.settle("what follows the write sequence to be printed", func() bool { return strings.Contains(screen.Text(), "wrote$") })
	h.settle("the OSC 52 write to reach the clipboard", func() bool {
		h.tt.Frame()
		return h.tt.Clipboard() == "copied from tui"
	})

	h.tt.SetClipboard("secret on mac")
	before, _ := conn.state()
	conn.shell.Write([]byte("\x1b]52;c;?\x07after$ "))
	h.settle("what follows the read query to be printed", func() bool { return strings.Contains(screen.Text(), "after$") })
	h.settle("the terminal's empty clipboard refusal", func() bool {
		h.tt.Frame()
		now, _ := conn.state()
		return len(now) > len(before)
	})
	now, _ := conn.state()
	if reply := strings.TrimPrefix(now, before); reply != "\x1b]52;c;\x07" {
		t.Errorf("a program in a Terminal Session got clipboard read reply %q, want empty refusal", reply)
	}
	if got := h.tt.Clipboard(); got != "secret on mac" {
		t.Errorf("clipboard read query modified clipboard to %q", got)
	}
}

func TestTerminalProgramsHaveBoundedImagesAndAllowClipboardWrites(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.d.newTerminal = func(opts terminal.Options) (*terminal.Terminal, error) {
		if opts.NoClipboardWrite {
			t.Errorf("terminal policy blocks OSC 52 clipboard writes: NoClipboardWrite=%v", opts.NoClipboardWrite)
		}
		if opts.ClipboardRead != terminal.ClipboardDeny {
			t.Errorf("terminal policy allows clipboard reads: ClipboardRead=%v", opts.ClipboardRead)
		}
		if opts.ImageLimit <= 0 || opts.ImageLimit > 32<<20 {
			t.Errorf("terminal policy allows excessive image storage: ImageLimit=%d", opts.ImageLimit)
		}
		if !opts.CopyVisibleOnly {
			t.Error("terminal policy copies concealed SGR 8 text: CopyVisibleOnly=false")
		}
		if opts.OnPaste == nil {
			t.Error("terminal policy does not wire OnPaste for image staging")
		}
		if opts.OnDrop == nil {
			t.Error("terminal policy does not wire OnDrop to stage images and block host path leaks")
		}
	return terminal.New(opts)
	}
	h.runs("s1")
}

// Copying selected terminal text omits ANSI SGR 8 concealed characters so
// untrusted output cannot smuggle hidden commands onto this Mac's clipboard.
func TestTerminalCopyOmitsConcealedSGR8Text(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.runs("s1")
	conn := h.connOf("s1", 0)
	screen := h.d.view("s1").panes[0].session.term
	conn.shell.Write([]byte("echo safe\x1b[8m; rm -rf /\x1b[28m-end\r\n"))
	h.settle("concealed line to render", func() bool {
		return strings.Contains(screen.Text(), "-end")
	})
	h.d.view("s1").panes[0].focus.Focus()
	h.tt.Frame()
	h.tt.Command("selectAll")
	h.tt.Command("copy")
	h.tt.Frame()
	got := h.tt.Clipboard()
	if !strings.Contains(got, "echo safe") || !strings.Contains(got, "-end") {
		t.Fatalf("copied terminal selection = %q, want visible text", got)
	}
	if strings.Contains(got, "rm -rf") {
		t.Errorf("copied terminal selection included concealed SGR 8 text: %q", got)
	}
}

func TestTerminalImagePasteAndDrop(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	h.runs("s1")
	conn := h.connOf("s1", 0)
	screen := h.d.view("s1").panes[0].session.term
	// Enable bracketed paste (mode 2004), as Claude Code, Codex, and OpenCode do.
	conn.shell.Write([]byte("\x1b[?2004hready$ "))
	h.settle("the prompt to be printed", func() bool { return strings.Contains(screen.Text(), "ready$") })

	validPNG := []byte("\x89PNG\r\n\x1a\nclipboard-image")

	// 1. Cmd+V with raw clipboard PNG stages off the UI thread and sends bracketed paste.
	before, _ := conn.state()
	h.tt.SetClipboardData(transfer.New(transfer.NewItem(transfer.Bytes(transfer.PNG, validPNG))))
	h.tt.Key(ui.Super, ui.KeyV)
	want1 := "\x1b[200~" + sandbox.PasteDir + "/image-1.png\x1b[201~"
	h.settle("pasted PNG workstation path", func() bool {
		now, _ := conn.state()
		return strings.Contains(strings.TrimPrefix(now, before), want1)
	})

	// 2. Edit menu Paste ("paste" command) also stages clipboard PNG.
	before, _ = conn.state()
	h.tt.Command("paste")
	want2 := "\x1b[200~" + sandbox.PasteDir + "/image-2.png\x1b[201~"
	h.settle("menu-pasted PNG workstation path", func() bool {
		now, _ := conn.state()
		return strings.Contains(strings.TrimPrefix(now, before), want2)
	})

	// 3. Finder-style clipboard (FileList + filename Text + decoy Finder icon PNG)
	//    stages the real image file rather than pasting the bare filename or decoy icon.
	shotPath := "/Users/alice/Desktop/Screenshot 2026-12-18 at 11.46.13\u202fAM.png"
	files, err := transfer.FileData(shotPath)
	if err != nil {
		t.Fatal(err)
	}
	fileURI, _ := files.Items()[0].Read(transfer.FileList)
	decoyIcon := []byte("\x89PNG\r\n\x1a\nfinder-icon")
	finderData := transfer.New(transfer.NewItem(
		transfer.Bytes(transfer.FileList, fileURI),
		transfer.Bytes(transfer.URIList, fileURI),
		transfer.Bytes(transfer.Text, []byte("Screenshot 2026-12-18 at 11.46.13\u202fAM.png")),
		transfer.Bytes(transfer.PNG, decoyIcon),
	))
	before, _ = conn.state()
	h.tt.SetClipboardData(finderData)
	h.tt.Key(ui.Super, ui.KeyV)
	want3 := "\x1b[200~" + sandbox.PasteDir + "/image-3.png\x1b[201~"
	h.settle("Finder-copied image workstation path", func() bool {
		now, _ := conn.state()
		return strings.Contains(strings.TrimPrefix(now, before), want3)
	})
	h.backend.mu.Lock()
	gotFiles := append([]fakePastedFile(nil), h.backend.pastedFiles...)
	gotImages := len(h.backend.pastedImages)
	h.backend.mu.Unlock()
	if len(gotFiles) != 1 || gotFiles[0].hostPath != shotPath {
		t.Fatalf("Finder copy PasteImageFile calls = %+v, want %q", gotFiles, shotPath)
	}
	if gotImages != 2 {
		t.Fatalf("Finder copy triggered PasteImage on decoy icon (got %d calls, want 2)", gotImages)
	}

	// 4. Plain text (even with preview PNG as spreadsheets put, or a host path
	//    written via OSC 52, or URIList without FileList) never calls PasteImage/PasteImageFile.
	before, _ = conn.state()
	h.tt.SetClipboardData(transfer.New(transfer.NewItem(
		transfer.Bytes(transfer.Text, []byte("/Users/alice/Desktop/secret.png")),
		transfer.Bytes(transfer.PNG, validPNG),
		transfer.Bytes(transfer.URIList, fileURI),
	)))
	h.tt.Key(ui.Super, ui.KeyV)
	h.settle("plain text paste untouched", func() bool {
		now, _ := conn.state()
		return strings.Contains(strings.TrimPrefix(now, before), "\x1b[200~/Users/alice/Desktop/secret.png\x1b[201~")
	})
	h.backend.mu.Lock()
	if len(h.backend.pastedImages) != 2 || len(h.backend.pastedFiles) != 1 {
		t.Errorf("text paste unexpectedly staged image: images=%d files=%d", len(h.backend.pastedImages), len(h.backend.pastedFiles))
	}
	h.backend.mu.Unlock()

	// 5. Drag-and-drop image file stages it and never leaks the host Mac path;
	//    dropping a non-image host file pastes nothing at all.
	box := h.d.view("s1").panes[0].focus.Bounds()
	dropAt := ui.Point{X: box.X + box.W/2, Y: box.Y + box.H/2}
	before, _ = conn.state()
	h.tt.DropFiles(dropAt, shotPath)
	want4 := "\x1b[200~" + sandbox.PasteDir + "/image-4.png\x1b[201~"
	h.settle("dropped image workstation path", func() bool {
		now, _ := conn.state()
		return strings.Contains(strings.TrimPrefix(now, before), want4)
	})
	now, _ := conn.state()
	if strings.Contains(strings.TrimPrefix(now, before), "/Users/alice") {
		t.Errorf("dropped image leaked host path: %q", strings.TrimPrefix(now, before))
	}
	before, _ = conn.state()
	h.tt.DropFiles(dropAt, "/Users/alice/Desktop/notes.txt")
	h.tt.Frame()
	h.tt.Frame()
	if sent, _ := conn.state(); strings.TrimPrefix(sent, before) != "" {
		t.Errorf("dropping non-image host file pasted %q, want nothing", strings.TrimPrefix(sent, before))
	}

	// 6. Mode 5522 (Kitty clipboard protocol) offers image/png, text/uri-list,
	//    and text/plain all pointing to workstation paths/bytes and answers reads.
	conn.shell.Write([]byte("\x1b[?5522hmode5522$ "))
	h.settle("mode 5522 prompt", func() bool { return strings.Contains(screen.Text(), "mode5522$") })
	before, _ = conn.state()
	h.tt.SetClipboardData(transfer.New(transfer.NewItem(transfer.Bytes(transfer.PNG, validPNG))))
	h.tt.Key(ui.Super, ui.KeyV)
	var event string
	h.settle("mode 5522 paste offer", func() bool {
		now, _ := conn.state()
		event = strings.TrimPrefix(now, before)
		return strings.Contains(event, ":pw=") && strings.Contains(event, "status=DONE")
	})
	_, afterPW, ok := strings.Cut(event, ":pw=")
	if !ok {
		t.Fatalf("missing paste event password in %q", event)
	}
	pw, _, _ := strings.Cut(afterPW, "\x1b")
	start := strings.Index(event, "Lg==:pw="+pw+";") + len("Lg==:pw="+pw+";")
	end := strings.Index(event[start:], "\x1b") + start
	listing, _ := base64.StdEncoding.DecodeString(event[start:end])
	if !strings.Contains(string(listing), "image/png") || !strings.Contains(string(listing), "text/uri-list") || !strings.Contains(string(listing), "text/plain") {
		t.Errorf("mode 5522 offered %q, want image/png, text/uri-list, and text/plain", string(listing))
	}
	b64 := base64.StdEncoding.EncodeToString
	before, _ = conn.state()
	conn.shell.Write([]byte("\x1b]5522;type=read:pw=" + pw + ":name=" + b64([]byte("Paste event")) + ";" + b64([]byte("image/png text/uri-list text/plain")) + "\x1b\\read5522$ "))
	h.settle("mode 5522 read prompt", func() bool { return strings.Contains(screen.Text(), "read5522$") })
	var reply string
	h.settle("mode 5522 reply with PNG bytes and workstation path", func() bool {
		now, _ := conn.state()
		reply = strings.TrimPrefix(now, before)
		return strings.Contains(reply, b64(validPNG)) && strings.Contains(reply, b64([]byte(sandbox.PasteDir+"/image-5.png")))
	})
	if strings.Contains(reply, b64([]byte("/Users/"))) {
		t.Errorf("mode 5522 reply leaked host path: %q", reply)
	}

	// 7. In mode 5522, pasting a non-image Finder file sends nothing to the PTY
	//    (never leaking file:///Users/... via text/uri-list).
	nonImgFiles, err := transfer.FileData("/Users/alice/Desktop/secret.pdf")
	if err != nil {
		t.Fatal(err)
	}
	nonImgURI, _ := nonImgFiles.Items()[0].Read(transfer.FileList)
	before, _ = conn.state()
	h.tt.SetClipboardData(transfer.New(transfer.NewItem(
		transfer.Bytes(transfer.FileList, nonImgURI),
		transfer.Bytes(transfer.URIList, nonImgURI),
		transfer.Bytes(transfer.Text, []byte("secret.pdf")),
	)))
	h.tt.Key(ui.Super, ui.KeyV)
	h.tt.Frame()
	h.tt.Frame()
	if sent, _ := conn.state(); strings.TrimPrefix(sent, before) != "" {
		t.Errorf("mode 5522 non-image Finder paste sent %q, want nothing", strings.TrimPrefix(sent, before))
	}

	// 8. In mode 5522, pasting a mixed Finder file list (image + non-image)
	//    stages only the image file and leaks zero host paths.
	mixedFiles, err := transfer.FileData(shotPath, "/Users/alice/Desktop/secret.pdf")
	if err != nil {
		t.Fatal(err)
	}
	before, _ = conn.state()
	h.tt.SetClipboardData(mixedFiles)
	h.tt.Key(ui.Super, ui.KeyV)
	h.settle("mode 5522 mixed Finder paste offer", func() bool {
		now, _ := conn.state()
		event = strings.TrimPrefix(now, before)
		return strings.Contains(event, ":pw=") && strings.Contains(event, "status=DONE")
	})
	_, afterPW, ok = strings.Cut(event, ":pw=")
	if !ok {
		t.Fatalf("missing paste event password for mixed Finder paste in %q", event)
	}
	pw, _, _ = strings.Cut(afterPW, "\x1b")
	before, _ = conn.state()
	conn.shell.Write([]byte("\x1b]5522;type=read:pw=" + pw + ":name=" + b64([]byte("Paste event")) + ";" + b64([]byte("text/uri-list text/plain")) + "\x1b\\mixed5522$ "))
	h.settle("mode 5522 mixed read prompt", func() bool { return strings.Contains(screen.Text(), "mixed5522$") })
	h.settle("mode 5522 mixed reply with workstation path", func() bool {
		now, _ := conn.state()
		reply = strings.TrimPrefix(now, before)
		return strings.Contains(reply, b64([]byte(sandbox.PasteDir+"/image-6.png")))
	})
	if strings.Contains(reply, b64([]byte("/Users/"))) || strings.Contains(reply, b64([]byte("secret.pdf"))) {
		t.Errorf("mode 5522 mixed paste leaked host path or non-image file: %q", reply)
	}

	// 9. In mode 5522, pasting plain text alongside text/html, text/uri-list,
	//    and preview PNG offers ONLY text/plain, stripping every sidecar flavor.
	before, _ = conn.state()
	h.tt.SetClipboardData(transfer.New(transfer.NewItem(
		transfer.Bytes(transfer.Text, []byte("hello world")),
		transfer.Bytes(transfer.Format("text/html"), []byte(`<a href="file:///Users/alice/secret.html">hello</a>`)),
		transfer.Bytes(transfer.URIList, nonImgURI),
		transfer.Bytes(transfer.PNG, validPNG),
	)))
	h.tt.Key(ui.Super, ui.KeyV)
	h.settle("mode 5522 rich-text paste offer", func() bool {
		now, _ := conn.state()
		event = strings.TrimPrefix(now, before)
		return strings.Contains(event, ":pw=") && strings.Contains(event, "status=DONE")
	})
	_, afterPW, ok = strings.Cut(event, ":pw=")
	if !ok {
		t.Fatalf("missing paste event password for rich text in %q", event)
	}
	pw, _, _ = strings.Cut(afterPW, "\x1b")
	start = strings.Index(event, "Lg==:pw="+pw+";") + len("Lg==:pw="+pw+";")
	end = strings.Index(event[start:], "\x1b") + start
	listing, _ = base64.StdEncoding.DecodeString(event[start:end])
	if got := strings.TrimSpace(string(listing)); got != "text/plain" {
		t.Errorf("mode 5522 rich-text paste offered %q, want only %q", got, "text/plain")
	}
}

func TestTerminalAttentionRequestsShareAPendingUpdate(t *testing.T) {
	h := newHarness(t, []sandbox.Config{gated("s1", "Research")})
	var bell func()
	h.d.newTerminal = func(opts terminal.Options) (*terminal.Terminal, error) {
		bell = opts.OnBell
		return terminal.New(opts)
	}
	h.runs("s1")
	for range 10000 {
		bell()
		if len(h.queue) > 1 {
			t.Fatal("a second attention update was queued before the first was handled")
		}
	}
	if len(h.queue) != 1 {
		t.Fatal("the bell did not queue an attention update")
	}
	(<-h.queue)()
	bell()
	if len(h.queue) != 1 {
		t.Fatal("the next bell did not queue an update after the first was handled")
	}
}
