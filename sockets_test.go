package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// linked returns the folders of the app's own packages that its process
// links: the main package's, and those of every package of the app that
// one of them imports.
func linked(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	var visit func(dir string)
	visit = func(dir string) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		names, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range file.Imports {
				if p, _ := strconv.Unquote(imp.Path.Value); strings.HasPrefix(p, "zeolite/") {
					visit(strings.TrimPrefix(p, "zeolite/"))
				}
			}
		}
	}
	visit(".")
	dirs := make([]string, 0, len(seen))
	for dir := range seen {
		dirs = append(dirs, dir)
	}
	slices.Sort(dirs)
	return dirs
}

// socketPackages are import paths whose dot-import or socket/dial/listen
// symbols are inspected by makesSockets.
var socketPackages = map[string]bool{
	"net":                        true,
	"net/http":                   true,
	"crypto/tls":                 true,
	"golang.org/x/net/websocket": true,
	"syscall":                    true,
	"golang.org/x/sys/unix":      true,
	"net/rpc":                    true,
	"net/rpc/jsonrpc":            true,
	"net/smtp":                   true,
	"golang.org/x/net/proxy":     true,
	"golang.org/x/net/http2":     true,
	"net/http/httputil":          true,
	"net/http/httptest":          true,
}

// forbiddenNetworkImports are packages whose very import in a linked
// package outside internal/probe is disallowed.
var forbiddenNetworkImports = map[string]bool{
	"net/rpc":                true,
	"net/rpc/jsonrpc":        true,
	"net/smtp":               true,
	"golang.org/x/net/proxy": true,
	"golang.org/x/net/http2": true,
	"net/http/httputil":      true,
	"net/http/httptest":      true,
}

// makesSockets reports every way a Go file makes a socket of its own,
// dials, listens, or looks up a name, resolving every import alias and
// dot-import to its canonical import path.
func makesSockets(t *testing.T, name string, source any) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	imported := map[string]string{}
	var found []string
	for _, imp := range file.Imports {
		importPath, _ := strconv.Unquote(imp.Path.Value)
		if forbiddenNetworkImports[importPath] {
			found = append(found, "import "+importPath)
		}
		if imp.Name != nil {
			switch imp.Name.Name {
			case "_":
				continue
			case ".":
				if socketPackages[importPath] {
					found = append(found, "dot-import "+importPath)
				}
				continue
			default:
				imported[imp.Name.Name] = importPath
			}
			continue
		}
		imported[path.Base(importPath)] = importPath
	}

	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, _ := sel.X.(*ast.Ident)
		if pkg == nil {
			return true
		}
		importPath, ok := imported[pkg.Name]
		if !ok {
			return true
		}
		member := sel.Sel.Name
		switch importPath {
		case "net":
			if strings.HasPrefix(member, "Dial") || strings.HasPrefix(member, "Listen") || strings.HasPrefix(member, "Lookup") ||
				strings.HasPrefix(member, "File") || strings.HasPrefix(member, "Resolve") ||
				member == "Resolver" || member == "DefaultResolver" {
				found = append(found, importPath+"."+member)
			}
		case "net/http":
			if member == "Client" || member == "Transport" || member == "Server" || strings.HasPrefix(member, "Default") ||
				strings.HasPrefix(member, "Listen") || strings.HasPrefix(member, "Serve") ||
				member == "Get" || member == "Head" || member == "Post" || member == "PostForm" {
				found = append(found, importPath+"."+member)
			}
		case "crypto/tls":
			if strings.HasPrefix(member, "Dial") || strings.HasPrefix(member, "Listen") || member == "NewListener" {
				found = append(found, importPath+"."+member)
			}
		case "golang.org/x/net/websocket":
			if strings.HasPrefix(member, "Dial") || member == "Handler" || member == "Server" {
				found = append(found, importPath+"."+member)
			}
		case "syscall", "golang.org/x/sys/unix":
			switch member {
			case "Socket", "Socketpair", "Connect", "Bind", "Listen", "Accept", "Accept4",
				"Sendto", "Sendmsg", "SendmsgN", "Recvfrom", "Recvmsg",
				"SYS_SOCKET", "SYS_CONNECT", "SYS_BIND", "SYS_LISTEN", "SYS_ACCEPT":
				found = append(found, importPath+"."+member)
			}
		case "net/rpc", "net/rpc/jsonrpc":
			if strings.HasPrefix(member, "Dial") || member == "Accept" || strings.HasPrefix(member, "Serve") || member == "HandleHTTP" {
				found = append(found, importPath+"."+member)
			}
		}
		return true
	})
	return found
}

// Of the app's own code that its process links, one package makes a
// socket: internal/probe, whose own test holds that each carries the
// asker's socket option, and which in the app only the Host Watchdog
// uses, with sockets bound to one of this Mac's physical Interfaces. No
// other package dials, listens, looks up a name or holds an HTTP client
// or server. What reaches Docker is Docker's client, on the Colima
// profile's socket; a sandbox's traffic is its Carrier's, in a process
// of its own.
func TestTheAppsProcessMakesSocketsOnlyForProbes(t *testing.T) {
	dirs := linked(t)
	for _, want := range []string{".", "internal/dashboard", "internal/hostwatch", "internal/orchestrator", "internal/probe", "internal/sandbox", "internal/viewport"} {
		if !slices.Contains(dirs, want) {
			t.Fatalf("the app's process is found to link %v, without %s: the test is not reading what it should", dirs, want)
		}
	}
	for _, not := range []string{"cmd/carrier", "cmd/gatekeeper", "integration"} {
		if slices.Contains(dirs, not) {
			t.Fatalf("the app's process is found to link %s", not)
		}
	}
	files, inProbe := 0, 0
	for _, dir := range dirs {
		names, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range names {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			files++
			found := makesSockets(t, name, nil)
			if dir == "internal/probe" {
				inProbe += len(found)
				continue
			}
			for _, how := range found {
				t.Errorf("%s uses %s: in the app's process only internal/probe makes a socket", name, how)
			}
		}
	}
	if files < 40 || inProbe < 3 {
		t.Fatalf("read %d files, and found %d such names in internal/probe: the test would prove little", files, inProbe)
	}

	// Self-test: the search catches aliased imports, tls.Dial,
	// websocket.Dial, rpc.Dial, syscall.Socket, unix.Socket, and dot
	// imports.
	sample := `package p
import (
	n "net"
	h "net/http"
	t "crypto/tls"
	ws "golang.org/x/net/websocket"
	r "net/rpc"
	s "syscall"
	u "golang.org/x/sys/unix"
)
func f() {
	n.Dial("tcp", "example.com:443")
	_ = n.Dialer{}
	n.Listen("tcp", ":0")
	n.LookupHost("example.com")
	n.ResolveTCPAddr("tcp", "example.com:443")
	_ = n.DefaultResolver
	h.Get("https://example.com")
	_ = h.Client{}
	_ = h.DefaultTransport
	h.ListenAndServe(":0", nil)
	t.Dial("tcp", "example.com:443", nil)
	_ = t.Dialer{}
	ws.Dial("ws://example.com", "", "http://example.com")
	r.Dial("tcp", "example.com:1234")
	s.Socket(s.AF_INET, s.SOCK_STREAM, 0)
	u.Socket(u.AF_INET, u.SOCK_STREAM, 0)
}`
	got := strings.Join(makesSockets(t, "sample.go", sample), " ")
	for _, want := range []string{
		"net.Dial", "net.Dialer", "net.Listen", "net.LookupHost", "net.ResolveTCPAddr", "net.DefaultResolver",
		"net/http.Get", "net/http.Client", "net/http.DefaultTransport", "net/http.ListenAndServe",
		"crypto/tls.Dial", "crypto/tls.Dialer",
		"golang.org/x/net/websocket.Dial",
		"import net/rpc", "net/rpc.Dial",
		"syscall.Socket", "golang.org/x/sys/unix.Socket",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the search missed %s: it found %s", want, got)
		}
	}

	dotSample := `package p
import . "net"
func f() { Dial("tcp", "example.com:443") }`
	if gotDot := strings.Join(makesSockets(t, "dot.go", dotSample), " "); !strings.Contains(gotDot, "dot-import net") {
		t.Errorf("the search missed a dot-import of net: %q", gotDot)
	}
}
