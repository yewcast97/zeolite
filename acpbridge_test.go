package main

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"zeolite/internal/configstore"
	"zeolite/internal/sandbox"
)

// checkMainInitializers ensures a non-test file in package main runs no
// init() function, no blank import, and no package-level var
// initializer with side effects (anything beyond pure regexp compilation
// or constant literals), so nothing of the window or backend runs
// before main()'s first statement dispatches acp-bridge.
func checkMainInitializers(t *testing.T, name string, source any) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, source, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	imported := map[string]string{}
	var violations []string
	for _, imp := range file.Imports {
		importPath, _ := strconv.Unquote(imp.Path.Value)
		if imp.Name != nil {
			if imp.Name.Name == "_" {
				violations = append(violations, name+": blank import "+importPath+" runs init before main")
				continue
			}
			imported[imp.Name.Name] = importPath
		} else {
			imported[path.Base(importPath)] = importPath
		}
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.Name == "init" {
				violations = append(violations, name+": declares init(), which runs before main's acp-bridge check")
			}
		case *ast.GenDecl:
			if d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, val := range vs.Values {
					ast.Inspect(val, func(n ast.Node) bool {
						call, ok := n.(*ast.CallExpr)
						if !ok {
							return true
						}
						// Pure regexp.MustCompile at package scope is allowed.
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
							if pkg, ok := sel.X.(*ast.Ident); ok && imported[pkg.Name] == "regexp" && sel.Sel.Name == "MustCompile" {
								return true
							}
						}
						violations = append(violations, name+": package-level var initializer calls a function before main's acp-bridge check")
						return false
					})
				}
			}
		}
	}
	return violations
}

// Started as a sandbox's ACP Bridge, the program is that before it is
// anything of the app: the first thing main does is to see whether it
// was started so, and then it does nothing else. No init() or
// side-effecting package initializer in main runs ahead of it.
func TestTheACPBridgeIsTheFirstThingMainDoes(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var first ast.Stmt
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "main" && fn.Recv == nil {
			first = fn.Body.List[0]
		}
	}
	var printed bytes.Buffer
	printer.Fprint(&printed, fset, first)
	got := strings.Join(strings.Fields(printed.String()), " ")
	if want := `if len(os.Args) > 1 && os.Args[1] == acpBridgeCommand { os.Exit(acpBridge(os.Args[2:], os.Stdin, os.Stdout, os.Stderr)) }`; got != want {
		t.Errorf("main begins with\n%s\nwant\n%s", got, want)
	}
	if acpBridgeCommand != "acp-bridge" {
		t.Errorf("the ACP Bridge's command is %q", acpBridgeCommand)
	}

	// Check every non-test Go file in package main (except e2e.go, which
	// must stay behind //go:build e2e) for init(), blank imports, and
	// side-effecting package-level var initializers.
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	checkedMainFiles := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		source, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if name == "e2e.go" {
			if !strings.HasPrefix(string(source), "//go:build e2e\n") {
				t.Errorf("e2e.go is not gated by //go:build e2e")
			}
			continue
		}
		checkedMainFiles++
		for _, v := range checkMainInitializers(t, name, source) {
			t.Error(v)
		}
	}
	if checkedMainFiles < 4 {
		t.Fatalf("checked %d files in package main, want at least 4", checkedMainFiles)
	}

	// Self-test: checkMainInitializers catches init(), blank imports,
	// and package-level function calls.
	initSamples := []struct {
		source string
		want   string
	}{
		{`package main; func init() {}`, "declares init()"},
		{`package main; import _ "github.com/egoist/mygo"`, "blank import"},
		{`package main; import "github.com/egoist/mygo"; var _ = mygo.App.Name()`, "package-level var initializer"},
		{`package main; var _ = someSideEffect()`, "package-level var initializer"},
	}
	for _, tc := range initSamples {
		got := strings.Join(checkMainInitializers(t, "sample.go", tc.source), "; ")
		if !strings.Contains(got, tc.want) {
			t.Errorf("checkMainInitializers(%q) = %q, want substring %q", tc.source, got, tc.want)
		}
	}

	// What the bridge is made of has nothing of the window: its file
	// imports no UI toolkit, and nothing that keeps a Shared Folder,
	// starts a Carrier or runs a Host Tool.
	bridge, err := parser.ParseFile(token.NewFileSet(), "acpbridge.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	var imports []string
	for _, imp := range bridge.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		imports = append(imports, p)
		if strings.Contains(p, "mygo") || strings.HasPrefix(p, "zeolite/") && !slices.Contains([]string{"zeolite/internal/acpbridge", "zeolite/internal/configstore", "zeolite/internal/orchestrator", "zeolite/internal/sandbox"}, p) {
			t.Errorf("acpbridge.go imports %s", p)
		}
	}
	if !slices.Contains(imports, "zeolite/internal/acpbridge") || !slices.Contains(imports, "zeolite/internal/orchestrator") {
		t.Fatalf("acpbridge.go imports %v: the test is not reading what it should", imports)
	}
}

// shellWords splits a line as a shell does, for what the app writes: a
// word as it is, or between single quotes.
func shellWords(t *testing.T, line string) []string {
	t.Helper()
	var words []string
	var word strings.Builder
	inWord, quoted := false, false
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case quoted && c == '\'':
			quoted = false
		case quoted:
			word.WriteByte(c)
		case c == '\'':
			quoted, inWord = true, true
		case c == '\\' && i+1 < len(line):
			i++
			word.WriteByte(line[i])
			inWord = true
		case c == ' ':
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		default:
			word.WriteByte(c)
			inWord = true
		}
	}
	if quoted {
		t.Fatalf("%q ends inside a quote", line)
	}
	if inWord {
		words = append(words, word.String())
	}
	return words
}

// The command line a client is given is read back as what it was made
// of, whatever the program's path holds.
func TestTheACPBridgesCommandLineIsReadBack(t *testing.T) {
	for _, executable := range []string{
		"/Applications/zeolite.app/Contents/MacOS/zeolite",
		"/Users/someone/My Apps/zeolite.app/Contents/MacOS/zeolite",
		"/tmp/it's here/zeolite",
		`/tmp/a "b" $c/zeolite`,
	} {
		for _, agent := range sandbox.KnownAgents {
			line := acpBridgeCommandLine(executable, "s-3f9a", agent.Executable)
			if strings.ContainsAny(line, "\n\t") {
				t.Errorf("the command line is not one line: %q", line)
			}
			words := shellWords(t, line)
			if len(words) != 4 || words[0] != executable || words[1] != acpBridgeCommand {
				t.Fatalf("%q is read as %q", line, words)
			}
			id, name, added, ok := acpBridgeArguments(words[2:])
			if !ok || id != "s-3f9a" || name != agent.Executable || len(added) != 0 {
				t.Errorf("%q is read as the sandbox %q and the agent %q with %q (%v)", line, id, name, added, ok)
			}
		}
	}
	if got := acpBridgeCommandLine("/Applications/zeolite.app/Contents/MacOS/zeolite", "s1", "claude"); got != "/Applications/zeolite.app/Contents/MacOS/zeolite acp-bridge s1 claude" {
		t.Errorf("a plain command line is written %q", got)
	}
	// What follows the agent is the agent's, as it was given.
	id, name, added, ok := acpBridgeArguments([]string{"s1", "opencode", "--model", "a b", ""})
	if !ok || id != "s1" || name != "opencode" || !slices.Equal(added, []string{"--model", "a b", ""}) {
		t.Errorf("read the sandbox %q, the agent %q and %q (%v)", id, name, added, ok)
	}
	for _, words := range [][]string{nil, {}, {"s1"}, {"", "claude"}, {"s1", ""}} {
		if _, _, _, ok := acpBridgeArguments(words); ok {
			t.Errorf("%q is read as a sandbox and an agent", words)
		}
	}
}

// The bridge says why it cannot start an agent, in the app's words, on
// its standard error, and writes nothing where the app's data is.
func TestTheACPBridgeSaysWhyItCannot(t *testing.T) {
	// No VM answers here: the Colima profile is looked for under a
	// home that has none.
	t.Setenv("HOME", t.TempDir())
	run := func(words ...string) (status int, said string) {
		var out, errOut bytes.Buffer
		status = acpBridge(words, strings.NewReader(""), &out, &errOut)
		if out.Len() != 0 {
			t.Errorf("%q: the bridge wrote %q where the protocol is", words, out.String())
		}
		return status, errOut.String()
	}

	// A data directory that is not there stays so.
	missing := filepath.Join(t.TempDir(), "nothing")
	t.Setenv("ZEOLITE_DATA_DIR", missing)
	if status, said := run("s1", "claude"); status != 1 || !strings.Contains(said, `no sandbox has the ID "s1"`) {
		t.Errorf("with no saved sandbox: status %d, %q", status, said)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("the bridge made the data directory: %v", err)
	}

	dir := t.TempDir()
	t.Setenv("ZEOLITE_DATA_DIR", dir)
	cfg := sandbox.NewConfig("s1", "Research")
	cfg.SharedFolder, cfg.ACPBridge = "research", true
	if err := configstore.Open(dir).Save([]sandbox.Config{cfg}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadDir(dir)

	for _, words := range [][]string{nil, {"s1"}, {"", "claude"}} {
		if status, said := run(words...); status != 2 || !strings.HasPrefix(said, "usage: zeolite acp-bridge <sandbox ID> <agent executable>") {
			t.Errorf("%q: status %d, %q", words, status, said)
		}
	}
	if status, said := run("s2", "claude"); status != 1 || !strings.Contains(said, `zeolite acp-bridge: no sandbox has the ID "s2"`) {
		t.Errorf("another sandbox's ID: status %d, %q", status, said)
	}
	// An agent that is none is said before anything is asked of the
	// VM, with the sandbox's name.
	if status, said := run("s1", "bash"); status != 1 || !strings.Contains(said, `zeolite acp-bridge: Research: "bash" is no agent that can be started here`) || !strings.Contains(said, "opencode") {
		t.Errorf("an agent that is none: status %d, %q", status, said)
	}
	if status, said := run("s1", "opencode", "--flag"); status != 1 || !strings.HasPrefix(said, "zeolite acp-bridge: Research: ") {
		t.Errorf("with no VM: status %d, %q", status, said)
	}
	after, _ := os.ReadDir(dir)
	if len(after) != len(before) {
		t.Errorf("the bridge wrote in the data directory: it holds %v", after)
	}
}

// fakeACPAgent is a scripted acpAgentStream for testing runACPBridge
// exit codes, error precedence, and Docker cleanup via Wait.
type fakeACPAgent struct {
	mu           sync.Mutex
	sharedFolder string
	readData     []byte
	readErr      error
	blockRead    bool
	closedCh     chan struct{}
	writeErr     error
	waitStatus   int
	waitErr      error
	waited       int
	closed       bool
	readPos      int
}

func newFakeACPAgent(sharedFolder string, waitStatus int) *fakeACPAgent {
	return &fakeACPAgent{
		sharedFolder: sharedFolder,
		waitStatus:   waitStatus,
		closedCh:     make(chan struct{}),
	}
}

func (f *fakeACPAgent) Read(p []byte) (int, error) {
	f.mu.Lock()
	if f.readPos < len(f.readData) {
		n := copy(p, f.readData[f.readPos:])
		f.readPos += n
		f.mu.Unlock()
		return n, nil
	}
	block := f.blockRead
	ch := f.closedCh
	readErr := f.readErr
	f.mu.Unlock()
	if block {
		<-ch
		return 0, io.EOF
	}
	if readErr != nil {
		return 0, readErr
	}
	return 0, io.EOF
}

func (f *fakeACPAgent) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	return len(p), nil
}

func (f *fakeACPAgent) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.closedCh)
	}
	return nil
}

func (f *fakeACPAgent) SharedFolder() string { return f.sharedFolder }

func (f *fakeACPAgent) Wait(context.Context) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waited++
	return f.waitStatus, f.waitErr
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// An uninstalled agent exiting 127 keeps its install hint even when the
// client's first write hits a broken pipe; bridge errors are reported
// even if the client stream also ended; and Wait always runs so the
// underlying Docker client closes.
func TestACPBridgeExitCodesAndCleanup(t *testing.T) {
	initMsg := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1}}` + "\n"

	// 1. Uninstalled agent exits 127 while client writes initialize and hits broken pipe.
	agent127 := newFakeACPAgent("/Users/Shared/zeolite/shared.noindex/research", 127)
	agent127.blockRead = true
	agent127.writeErr = errors.New("broken pipe")
	var out, said bytes.Buffer
	status := runACPBridge("Research", "claude", agent127, strings.NewReader(initMsg), &out, &said)
	if status != 127 {
		t.Errorf("uninstalled agent: status = %d, want 127 (said: %q)", status, said.String())
	}
	if !strings.Contains(said.String(), "its workstation has no program claude-agent-acp") {
		t.Errorf("uninstalled agent: missing install hint in %q", said.String())
	}
	if agent127.waited != 1 {
		t.Errorf("uninstalled agent: Wait called %d times, want 1", agent127.waited)
	}

	// 2. Non-executable agent exits 126.
	agent126 := newFakeACPAgent("/Users/Shared/zeolite/shared.noindex/research", 126)
	out.Reset()
	said.Reset()
	status = runACPBridge("Research", "opencode", agent126, strings.NewReader(""), &out, &said)
	if status != 126 || !strings.Contains(said.String(), "cannot run opencode") {
		t.Errorf("status 126: status = %d, said = %q", status, said.String())
	}
	if agent126.waited != 1 {
		t.Errorf("status 126: Wait called %d times, want 1", agent126.waited)
	}

	// 3. Bridge error is checked BEFORE client.ended.Load().
	// failingReader sets client.ended=true AND makes Serve return an error.
	agentErr := newFakeACPAgent("/Users/Shared/zeolite/shared.noindex/research", 0)
	agentErr.blockRead = true
	out.Reset()
	said.Reset()
	status = runACPBridge("Research", "opencode", agentErr, failingReader{err: errors.New("client read error")}, &out, &said)
	if status != 1 || !strings.Contains(said.String(), "client read error") {
		t.Errorf("bridge error with client ended: status = %d, said = %q; want status 1 and error", status, said.String())
	}
	if agentErr.waited != 1 {
		t.Errorf("bridge error: Wait called %d times, want 1", agentErr.waited)
	}

	// 4. Clean client EOF exits 0 with nothing printed, AND still calls Wait (closing Docker).
	agentEOF := newFakeACPAgent("/Users/Shared/zeolite/shared.noindex/research", 129)
	agentEOF.blockRead = true
	out.Reset()
	said.Reset()
	status = runACPBridge("Research", "opencode", agentEOF, strings.NewReader(""), &out, &said)
	if status != 0 || said.Len() != 0 {
		t.Errorf("clean client EOF: status = %d, said = %q; want 0 and empty", status, said.String())
	}
	if agentEOF.waited != 1 {
		t.Errorf("clean client EOF: Wait called %d times, want 1 so docker client closes", agentEOF.waited)
	}

	// 5. Agent exits non-zero while client is still open -> reports status.
	pr, pw := io.Pipe()
	defer pw.Close()
	agentCrash := newFakeACPAgent("/Users/Shared/zeolite/shared.noindex/research", 2)
	out.Reset()
	said.Reset()
	status = runACPBridge("Research", "opencode", agentCrash, pr, &out, &said)
	if status != 2 || !strings.Contains(said.String(), "ended with status 2") {
		t.Errorf("agent exit 2: status = %d, said = %q", status, said.String())
	}
	if agentCrash.waited != 1 {
		t.Errorf("agent exit 2: Wait called %d times, want 1", agentCrash.waited)
	}
}
