package main

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"zeolite/internal/sandbox"
)

// device stands in for a TUN device: what the namespace sends is read
// from it a packet at a time, and what is written to it is a packet the
// namespace receives.
type device struct {
	sends    chan []byte
	received chan []byte
}

func (d *device) Read(p []byte) (int, error) {
	packet, ok := <-d.sends
	if !ok {
		return 0, io.ErrClosedPipe
	}
	return copy(p, packet), nil
}

func (d *device) Write(p []byte) (int, error) {
	d.received <- append([]byte(nil), p...)
	return len(p), nil
}

func TestPacketsCrossBetweenTheDeviceAndTheStream(t *testing.T) {
	d := &device{sends: make(chan []byte, 8), received: make(chan []byte, 8)}
	fromApp, appWrites := io.Pipe()
	appReads, toApp := io.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- pump(d, fromApp, toApp) }()

	// What the namespace sends reaches the stream, each packet behind its
	// length.
	buf := make([]byte, sandbox.MaxPacket)
	for _, packet := range [][]byte{[]byte("a packet"), bytes.Repeat([]byte{7}, sandbox.PacketMTU), {}} {
		d.sends <- packet
		n, err := sandbox.ReadPacket(appReads, buf)
		if err != nil || !bytes.Equal(buf[:n], packet) {
			t.Fatalf("a packet of %d bytes reached the stream as %d (%v)", len(packet), n, err)
		}
	}
	// And what the stream carries reaches the device, a packet at a time.
	var frames []byte
	for _, packet := range []string{"first", "second"} {
		frames, _ = sandbox.AppendPacket(frames, []byte(packet))
	}
	go appWrites.Write(frames)
	for _, want := range []string{"first", "second"} {
		select {
		case got := <-d.received:
			if string(got) != want {
				t.Errorf("the device received %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a packet off the stream did not reach the device")
		}
	}

	// When the app's side of the stream ends, tun ends.
	appWrites.Close()
	select {
	case err := <-ended:
		if err != io.EOF {
			t.Errorf("the stream's end stopped tun with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tun outlived its stream")
	}
}

func TestTunEndsWhenEitherSideDoes(t *testing.T) {
	for what, end := range map[string]func(d *device, appWrites *io.PipeWriter, appReads *io.PipeReader){
		"the device is gone":      func(d *device, _ *io.PipeWriter, _ *io.PipeReader) { close(d.sends) },
		"nobody reads the stream": func(d *device, _ *io.PipeWriter, appReads *io.PipeReader) { appReads.Close(); d.sends <- []byte("x") },
		"the stream is cut in a packet": func(_ *device, appWrites *io.PipeWriter, _ *io.PipeReader) {
			appWrites.Write([]byte{0, 9, 1})
			appWrites.Close()
		},
		"the stream holds what is no packet": func(_ *device, appWrites *io.PipeWriter, _ *io.PipeReader) { appWrites.Write([]byte{0xff, 0xff}) },
	} {
		d := &device{sends: make(chan []byte, 8), received: make(chan []byte, 8)}
		fromApp, appWrites := io.Pipe()
		appReads, toApp := io.Pipe()
		ended := make(chan error, 1)
		go func() { ended <- pump(d, fromApp, toApp) }()
		go end(d, appWrites, appReads)
		select {
		case err := <-ended:
			if err == nil {
				t.Errorf("%s: tun stopped without saying why", what)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: tun went on", what)
		}
	}
}

// tunAllowedUnix lists the exact golang.org/x/sys/unix selectors each
// file may use: main.go ignores SIGPIPE; device_linux.go opens and
// configures the TUN device via ioctls and never connects, binds,
// listens or sends.
var (
	tunMainUnix = map[string]bool{
		"SIGPIPE": true,
	}
	tunDeviceUnix = map[string]bool{
		"AF_INET": true, "Close": true, "IFF_NO_PI": true, "IFF_TUN": true, "IFF_UP": true,
		"IFNAMSIZ": true, "IoctlIfreq": true, "NewIfreq": true, "O_CLOEXEC": true, "O_RDWR": true,
		"Open": true, "RTF_UP": true, "SIOCADDRT": true, "SIOCGIFFLAGS": true, "SIOCSIFADDR": true,
		"SIOCSIFFLAGS": true, "SIOCSIFMTU": true, "SIOCSIFNETMASK": true, "SOCK_CLOEXEC": true,
		"SOCK_DGRAM": true, "SYS_IOCTL": true, "SetNonblock": true, "Socket": true, "Syscall": true,
		"TUNSETIFF": true,
	}
)

// tunConnectionViolations checks one parsed Go file of cmd/tun for any
// network import or disallowed golang.org/x/sys/unix selector.
func tunConnectionViolations(file *ast.File, allowDevice bool) []string {
	var bad []string
	unixNames := map[string]bool{}
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		switch {
		case importPath == "net" || strings.HasPrefix(importPath, "net/") || importPath == "os/exec" || importPath == "syscall" || importPath == "crypto/tls":
			bad = append(bad, "imports "+importPath)
		case importPath == "golang.org/x/sys/unix":
			local := path.Base(importPath)
			if imp.Name != nil {
				local = imp.Name.Name
			}
			if local == "." {
				bad = append(bad, "dot-imports golang.org/x/sys/unix")
			} else if local != "_" {
				unixNames[local] = true
			}
		}
	}
	allowed := tunMainUnix
	if allowDevice {
		allowed = tunDeviceUnix
	}
	sockets := 0
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, _ := sel.X.(*ast.Ident)
		if pkg == nil || !unixNames[pkg.Name] {
			return true
		}
		if !allowed[sel.Sel.Name] {
			bad = append(bad, "uses unix."+sel.Sel.Name)
		}
		if sel.Sel.Name == "Socket" {
			sockets++
			if !allowDevice || sockets > 1 {
				bad = append(bad, "extra unix.Socket")
			}
		}
		return true
	})
	return bad
}

// tun moves packets and opens no connection: it has no code that could.
func TestTunOpensNoConnection(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files++
		for _, problem := range tunConnectionViolations(file, name == "device_linux.go") {
			t.Errorf("%s %s", name, problem)
		}
	}
	if files < 4 {
		t.Fatalf("read %d files: the test would prove little", files)
	}

	// The guard must catch planted unix.Socket / unix.Connect / aliased unix calls.
	for desc, sample := range map[string]struct {
		code        string
		allowDevice bool
	}{
		"unix.Connect in device_linux.go": {
			code:        `package main; import "golang.org/x/sys/unix"; func f() { _ = unix.Connect(0, nil) }`,
			allowDevice: true,
		},
		"aliased unix.Connect": {
			code:        `package main; import u "golang.org/x/sys/unix"; func f() { _ = u.Connect(0, nil) }`,
			allowDevice: true,
		},
		"unix.Socket outside device_linux.go": {
			code:        `package main; import "golang.org/x/sys/unix"; func f() { _, _ = unix.Socket(0, 0, 0) }`,
			allowDevice: false,
		},
		"second unix.Socket in device_linux.go": {
			code:        `package main; import "golang.org/x/sys/unix"; func f() { _, _ = unix.Socket(0, 0, 0); _, _ = unix.Socket(0, 0, 0) }`,
			allowDevice: true,
		},
	} {
		file, err := parser.ParseFile(token.NewFileSet(), "x.go", sample.code, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := tunConnectionViolations(file, sample.allowDevice); len(got) == 0 {
			t.Errorf("the guard missed %s", desc)
		}
	}
}
