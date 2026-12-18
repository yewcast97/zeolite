package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"zeolite/internal/sandbox"
)

func TestDescribeMCPMessage(t *testing.T) {
	tests := []struct {
		line            string
		method, summary string
	}{
		{`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"navigate","arguments":{"url":"http://localhost:3000"}}}`,
			"tools/call", `{"name":"navigate","arguments":{"url":"http://localhost:3000"}}`},
		{`{"jsonrpc":"2.0","id":"a1","result":{"content":[]}}`, "", `{"content":[]}`},
		{`{"jsonrpc":"2.0","id":8,"error":{"code":-32601,"message":"no such tool"}}`, "", `error {"code":-32601,"message":"no such tool"}`},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, "notifications/initialized", ""},
	}
	for _, tt := range tests {
		got := describeMCPMessage([]byte(tt.line))
		if got.Method != tt.method || got.Summary != tt.summary {
			t.Errorf("%s\n  described as %+v", tt.line, got)
		}
	}

	long := describeMCPMessage([]byte(`{"id":1,"result":"` + strings.Repeat("好", 500) + `"}`))
	if n := len([]rune(long.Summary)); n != summaryLimit+1 {
		t.Errorf("a long result is summarized in %d characters", n)
	}
	longMethod := describeMCPMessage([]byte(`{"id":1,"method":"` + strings.Repeat("m", 500) + `"}`))
	if n := len([]rune(longMethod.Method)); n != summaryLimit+1 {
		t.Errorf("a long method is summarized in %d characters", n)
	}
	if got := describeMCPMessage([]byte("plain text\n")); !strings.HasPrefix(got.Summary, "not JSON-RPC") {
		t.Errorf("a line that is not JSON is described as %+v", got)
	}
}

func TestCopyLinesPassesEverythingThrough(t *testing.T) {
	in := "{\"id\":1}\n{\"id\":2}\nno newline at the end"
	var out bytes.Buffer
	var seen []string
	copyLines(&out, strings.NewReader(in), func(line []byte) []byte {
		seen = append(seen, string(line))
		return line
	})
	if out.String() != in {
		t.Errorf("copied %q", out.String())
	}
	if len(seen) != 3 {
		t.Errorf("saw %d lines", len(seen))
	}
}

func TestSessionIDs(t *testing.T) {
	if _, err := sessionFile("s1-a3f9"); err != nil {
		t.Error(err)
	}
	for _, id := range []string{"", "../etc/passwd", "a/b", "UPPER", strings.Repeat("x", 65)} {
		if _, err := sessionFile(id); err == nil {
			t.Errorf("%q is accepted as a session ID", id)
		}
	}
}

func TestStatSession(t *testing.T) {
	tests := []struct {
		stat string
		want int
		ok   bool
	}{
		{"61 (bash) S 0 61 61 34816 79 4194560 ...", 61, true},
		// A command name with spaces and parentheses.
		{"79 (my (odd) tool) R 61 79 61 34816 79 4194304 ...", 61, true},
		{"garbage", 0, false},
	}
	for _, tt := range tests {
		got, ok := statSession(tt.stat)
		if got != tt.want || ok != tt.ok {
			t.Errorf("%q: session %d, %v", tt.stat, got, ok)
		}
	}
}

// A Terminal Session is a login shell and nothing else: its command line
// is one word, which no request can add to, and what starts it gives a
// shell no text to read and no program to start. The supervisor's one
// command that gives a shell a text is the ACP Bridge's, and that text
// is fixed.
func TestASessionIsALoginShell(t *testing.T) {
	if len(shellArgv) != 1 || shellArgv[0] != "-bash" {
		t.Errorf("a session's shell is %q, want a login shell alone", shellArgv)
	}
	source, err := os.ReadFile("session.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, never := range []string{`"-c"`, "--login", "os/exec"} {
		if strings.Contains(string(source), never) {
			t.Errorf("session.go holds %s: a session's shell is given nothing to read or to start", never)
		}
	}
	main, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), `(len(args) == 2 || len(args) == 3) && args[0] == "shell"`) {
		t.Error("the supervisor's command for a session is not a shell by the session's ID and optional source session ID alone")
	}
}

func TestASessionInheritsWorkingDirectoryFromAnotherSession(t *testing.T) {
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	root := t.TempDir()
	baseDir := filepath.Join(root, "base")
	targetDir := filepath.Join(root, "target")
	goneDir := filepath.Join(root, "gone")
	for _, d := range []string{baseDir, targetDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	baseReal, err := filepath.EvalSymlinks(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	targetReal, err := filepath.EvalSymlinks(targetDir)
	if err != nil {
		t.Fatal(err)
	}

	oldProc, oldSessions := procDir, sessionDir
	procDir, sessionDir = filepath.Join(root, "proc"), filepath.Join(root, "sessions")
	t.Cleanup(func() { procDir, sessionDir = oldProc, oldSessions })
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}

	makeProc := func(pid int, start uint64, cwd string) {
		dir := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := fmt.Sprintf("%d (bash) S 1 %d %d 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0", pid, pid, pid, start)
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(cwd, filepath.Join(dir, "cwd")); err != nil {
			t.Fatal(err)
		}
	}
	makeProc(101, 4242, targetDir)
	makeProc(102, 9999, targetDir)
	makeProc(103, 5555, goneDir)

	if err := os.WriteFile(filepath.Join(sessionDir, "live"), []byte("101 4242"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, "reused"), []byte("102 1111"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sessionDir, "missingdir"), []byte("103 5555"), 0o600); err != nil {
		t.Fatal(err)
	}

	reset := func() {
		if err := os.Chdir(baseDir); err != nil {
			t.Fatal(err)
		}
	}
	wd := func() string {
		got, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		real, err := filepath.EvalSymlinks(got)
		if err != nil {
			t.Fatal(err)
		}
		return real
	}

	reset()
	if !enterSessionDir("live") || wd() != targetReal {
		t.Fatalf("live session cwd = %q, want %q", wd(), targetReal)
	}

	for _, id := range []string{"", "../etc", "unknown", "reused", "missingdir"} {
		reset()
		if enterSessionDir(id) || wd() != baseReal {
			t.Errorf("enterSessionDir(%q) changed wd to %q, want unchanged %q", id, wd(), baseReal)
		}
	}

	env := withoutEnv([]string{"HOME=/workspace", "PWD=/workspace", "TERM=xterm-256color", "PWD_KEEP=1"}, "PWD")
	if len(env) != 3 || env[0] != "HOME=/workspace" || env[1] != "TERM=xterm-256color" || env[2] != "PWD_KEEP=1" {
		t.Errorf("withoutEnv(PWD) = %q", env)
	}
}

// The server by which an agent tells of its state speaks for the
// Terminal Session it descends from, however far up that is: the
// session's shell started the agent, the agent its client's servers.
// It reads the kernel's list of processes, and no terminal.
func TestTheStateServerFindsItsSession(t *testing.T) {
	dir := t.TempDir()
	oldProc, oldSessions := procDir, sessionDir
	procDir, sessionDir = filepath.Join(dir, "proc"), filepath.Join(dir, "sessions")
	defer func() { procDir, sessionDir = oldProc, oldSessions }()

	// process puts a process where the kernel would show it.
	process := func(pid, parent int) {
		at := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(at, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := fmt.Sprintf("%d (a (tool) of its own) S %d %d %d 34816 0 0", pid, parent, pid, pid)
		if err := os.WriteFile(filepath.Join(at, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	self := os.Getpid()

	// With no Terminal Session above it there is none to speak for.
	process(self, 70)
	process(70, 1)
	if id, err := ownSession(); err == nil || id != "" {
		t.Errorf("with no Terminal Session above the server it speaks for %q (%v)", id, err)
	}

	// The shell of the session aaa is 61, and another session, bbb, is
	// not the server's: the server is started by the bridge, 70, which
	// the agent, 65, started.
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(sessionDir, "aaa"), []byte("61"), 0o600)
	os.WriteFile(filepath.Join(sessionDir, "bbb"), []byte("90"), 0o600)
	process(self, 70)
	process(70, 65)
	process(65, 61)
	process(61, 1)
	process(90, 1)
	if id, err := ownSession(); err != nil || id != "aaa" {
		t.Errorf("the server speaks for the session %q (%v), want aaa", id, err)
	}
	// One whose agent left it to the workstation's first process has no
	// session any more.
	process(70, 1)
	if id, err := ownSession(); err == nil {
		t.Errorf("a server that was left to the first process speaks for %q", id)
	}
	source, err := os.ReadFile("state.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, never := range []string{`"fd"`, "/dev/", "OpenFile", "os/exec", `"\a"`} {
		if strings.Contains(string(source), never) {
			t.Errorf("state.go names %s: a raised hand goes by the Link, and rings no terminal", never)
		}
	}
}

// What every start writes into the sandbox's Home does not stop the
// workstation when it cannot be written: one registry's failure is
// reported, and the others are written all the same. No file that tells
// agents how to work is written there.
func TestAHomeThatRefusesAFileIsStillPrepared(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes where a mode forbids it")
	}
	dir := t.TempDir()
	files := homeFiles{
		home:          dir,
		ownRegistries: filepath.Join(dir, "own"),
		sharedFolder:  filepath.Join(dir, "shared"),
	}
	// Claude Code's registry is a file that is no JSON.
	if err := os.WriteFile(filepath.Join(dir, ".claude.json"), []byte("// mine\n{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	errs := prepareHome(files, "/usr/local/bin/supervisor", sandbox.SupervisorConfig{})
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), ".claude.json") {
		t.Fatalf("preparing a Home with a registry that does not read: %v", errs)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, ".claude.json")); string(data) != "// mine\n{}" {
		t.Errorf("the registry that does not read now holds %q", data)
	}
	// Every sandbox has the state server and the Web Test Browser server:
	// the other agents' registries hold both.
	for _, written := range []string{filepath.Join(files.ownRegistries, "opencode.json"), filepath.Join(dir, ".codex", "config.toml"), filepath.Join(dir, ".kimi-code", "mcp.json")} {
		if data, err := os.ReadFile(written); err != nil || !strings.Contains(string(data), "sandbox") || !strings.Contains(string(data), "browser") {
			t.Errorf("%s was not written with sandbox and browser beside the one that failed: %v", filepath.Base(written), err)
		}
	}
	for _, never := range []string{"AGENTS.md", "CLAUDE.md"} {
		if _, err := os.Stat(filepath.Join(dir, never)); err == nil {
			t.Errorf("%s was written into the Home", never)
		}
	}
}

// A sandbox that has no Shared Folder has no /workspace/shared: the
// empty folder a start with one left in the Home is removed, where it
// would look like a Shared Folder.
// Nothing that holds anything is removed, and nothing is where the
// sandbox has a Shared Folder.
func TestTheLeftoverSharedFolderIsRemovedFromAHome(t *testing.T) {
	prepare := func(t *testing.T, shared bool, make func(path string)) (string, []error) {
		t.Helper()
		dir := t.TempDir()
		files := homeFiles{
			home:          dir,
			ownRegistries: filepath.Join(dir, "own"),
			sharedFolder:  filepath.Join(dir, "shared"),
		}
		if make != nil {
			make(files.sharedFolder)
		}
		return files.sharedFolder, prepareHome(files, "/usr/local/bin/supervisor", sandbox.SupervisorConfig{SharedFolder: shared})
	}
	empty := func(path string) {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	full := func(path string) {
		empty(path)
		if err := os.WriteFile(filepath.Join(path, "notes"), []byte("mine"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file := func(path string) {
		if err := os.WriteFile(path, []byte("a file"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if path, errs := prepare(t, false, empty); len(errs) != 0 {
		t.Errorf("removing the empty folder: %v", errs)
	} else if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Errorf("the empty folder a Shared Folder left is still there: %v", err)
	}
	if _, errs := prepare(t, false, nil); len(errs) != 0 {
		t.Errorf("with no folder to remove: %v", errs)
	}
	if path, errs := prepare(t, false, full); len(errs) != 0 {
		t.Errorf("with a folder that holds something: %v", errs)
	} else if data, _ := os.ReadFile(filepath.Join(path, "notes")); string(data) != "mine" {
		t.Error("a folder that holds something was removed")
	}
	if path, errs := prepare(t, false, file); len(errs) != 0 {
		t.Errorf("with a file of that name: %v", errs)
	} else if data, _ := os.ReadFile(path); string(data) != "a file" {
		t.Error("a file of that name was removed")
	}
	// With a Shared Folder, the folder is its mountpoint and stays.
	if path, errs := prepare(t, true, empty); len(errs) != 0 {
		t.Errorf("with a Shared Folder: %v", errs)
	} else if _, err := os.Lstat(path); err != nil {
		t.Errorf("the Shared Folder's place was removed: %v", err)
	}
}

// A process is an agent by the name it was started under: its own, or
// under an interpreter the name of its script, which is the first thing
// the interpreter is given that is no option. A shell script named like
// an agent runs under a shell, and is not taken for one.
func TestAgentOf(t *testing.T) {
	for want, lines := range map[string][][]string{
		"claude": {
			{"claude"}, {"/workspace/.local/bin/claude"}, {"claude", "--resume"},
			{"node", "/workspace/.npm-global/bin/claude"}, {"/usr/local/bin/node", "--no-warnings", "/workspace/.npm-global/bin/claude", "-p", "codex"},
			{"node", "--require", "./x.js", "/workspace/.npm-global/bin/claude"},
			{"node", "-r", "./x.js", "/workspace/.npm-global/bin/claude"},
			{"deno", "run", "-A", "/workspace/bin/claude"},
			{"deno", "run", "--config", "deno.json", "/workspace/bin/claude"},
		},
		"codex":    {{"codex"}, {"node", "/workspace/.npm-global/lib/node_modules/codex/bin/codex.js"}, {"node", "codex.mjs"}, {"deno", "--allow-all", "/workspace/bin/codex.js"}},
		"opencode": {{"/workspace/.opencode/bin/opencode"}, {"bun", "/workspace/.bun/bin/opencode"}},
		"kimi":     {{"python3", "/workspace/.kimi-code/bin/kimi"}, {"/usr/bin/python3.12", "-u", "kimi.py"}, {"python", "kimi"}},
		"omp":      {{"bun", "/workspace/.bun/bin/omp"}, {"bun", "run", "/workspace/.bun/bin/omp"}, {"bun", "run", "--preload", "./init.ts", "/workspace/.bun/bin/omp"}, {"omp"}},
		"agy":      {{"/workspace/.local/bin/agy"}},
		"grok":     {{"grok"}, {"node", "grok.cjs"}},
		"": {
			nil, {}, {""}, {"bash"}, {"-bash"}, {"vi", "claude"}, {"top"},
			// A shell script named like an agent, and a shell told its name.
			{"/bin/sh", "/workspace/.local/bin/claude"}, {"bash", "/workspace/bin/codex"}, {"sh", "-c", "claude"}, {"bash", "claude"},
			// An interpreter whose script is something else, or that has none.
			{"node"}, {"node", "/workspace/app/server.js", "claude"}, {"node", "-e", "console.log(1)", "claude"},
			{"python3", "-m", "http.server", "claude"}, {"python3", "-c", "print('claude')"}, {"node", "--version"},
			{"bun", "run", "server.js", "omp"}, {"deno", "run", "-A", "server.ts", "claude"},
			{"node", "/workspace/claude/index.js"}, {"python3", "/workspace/tools/claude.txt"},
			// What is only named like one.
			{"claude-code"}, {"Claude"}, {"/workspace/claude/bin/run"}, {"notclaude"}, {"ruby", "claude"},
		},
	} {
		for _, argv := range lines {
			if got := agentOf(argv); got != want {
				t.Errorf("%q is taken for the agent %q, want %q", argv, got, want)
			}
		}
	}
	for _, a := range sandbox.KnownAgents {
		if agentOf([]string{a.Executable}) != a.Executable {
			t.Errorf("%s is not known by its executable", a.Title)
		}
	}
}

// What the supervisor says of the sessions comes from the kernel's list
// of processes: each recorded session that has a process left, with the
// agent among its processes. A session whose processes are gone is not
// reported, and a process of another session says nothing of this one.
func TestSessionStates(t *testing.T) {
	dir := t.TempDir()
	oldProc, oldSessions := procDir, sessionDir
	procDir, sessionDir = filepath.Join(dir, "proc"), filepath.Join(dir, "sessions")
	defer func() { procDir, sessionDir = oldProc, oldSessions }()
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	process := func(pid, session int, argv ...string) {
		at := filepath.Join(procDir, strconv.Itoa(pid))
		if err := os.MkdirAll(at, 0o755); err != nil {
			t.Fatal(err)
		}
		stat := fmt.Sprintf("%d (some (odd) name) S 1 %d %d 34816 0 0", pid, pid, session)
		if err := os.WriteFile(filepath.Join(at, "stat"), []byte(stat), 0o644); err != nil {
			t.Fatal(err)
		}
		cmdline := strings.Join(argv, "\x00")
		if len(argv) > 0 {
			cmdline += "\x00"
		}
		if err := os.WriteFile(filepath.Join(at, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	record := func(id string, leader int) {
		if err := os.WriteFile(filepath.Join(sessionDir, id), []byte(strconv.Itoa(leader)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// What is no process: the kernel lists other things too.
	os.MkdirAll(filepath.Join(procDir, "self"), 0o755)

	// A shell alone; a shell with an agent under node, and its tools; a
	// shell whose agent's tool, in a session of its own, is named like
	// another agent; a session whose shell is gone; and one that was
	// never started.
	record("aaa", 100)
	process(100, 100, "-bash")
	record("bbb", 200)
	process(200, 200, "-bash")
	process(210, 200, "node", "/workspace/.npm-global/bin/claude")
	process(215, 200, "/bin/sh", "-c", "sleep 100")
	record("ccc", 300)
	process(300, 300, "-bash")
	process(310, 300, "bash", "/workspace/bin/launcher")
	process(320, 300, "/workspace/.opencode/bin/opencode")
	process(330, 330, "codex", "exec")
	record("ddd", 400)
	record("eee", 0)
	os.WriteFile(filepath.Join(sessionDir, "fff"), []byte("not a number"), 0o600)

	got, err := sessionStates()
	if err != nil {
		t.Fatalf("sessionStates: %v", err)
	}
	want := []sandbox.SessionState{{ID: "aaa"}, {ID: "bbb", Agent: "claude"}, {ID: "ccc", Agent: "opencode"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the sessions are said to be %+v, want %+v", got, want)
	}

	// Two agents in one session: the one that was there first.
	process(205, 200, "codex")
	if got, err := sessionStates(); err != nil || len(got) != 3 || got[1].Agent != "codex" {
		t.Errorf("with two agents in a session it is said to be %+v (%v)", got, err)
	}
	// The agent quits: its session is a shell's again.
	os.RemoveAll(filepath.Join(procDir, "205"))
	os.RemoveAll(filepath.Join(procDir, "210"))
	if got, err := sessionStates(); err != nil || len(got) != 3 || got[1].Agent != "" {
		t.Errorf("after its agent quit the session is said to be %+v (%v)", got, err)
	}
	// With no session recorded there is nothing to say, and nothing is
	// read of a session's terminal: the source opens no such file.
	source, err := os.ReadFile("sessionfacts.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, never := range []string{`"fd"`, "/dev/", "pts", "OpenFile"} {
		if strings.Contains(string(source), never) {
			t.Errorf("sessionfacts.go names %s: what a session is said to run comes from its processes' names alone", never)
		}
	}
}

// fakeFullProcStat writes a /proc/<pid>/stat line with all 22 fields
// through starttime (index 19 after ')') and the given single-letter state.
func fakeFullProcStat(t *testing.T, pid, ppid, session int, state byte, startTime uint64, argv ...string) {
	t.Helper()
	at := filepath.Join(procDir, strconv.Itoa(pid))
	if err := os.MkdirAll(at, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (proc) %c %d %d %d 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 %d", pid, state, ppid, pid, session, startTime)
	if err := os.WriteFile(filepath.Join(at, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	if len(argv) > 0 {
		cmdline := strings.Join(argv, "\x00") + "\x00"
		if err := os.WriteFile(filepath.Join(at, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// A hangup that arrives before shell writes its PID leaves a tombstone
// so shell sees it and exits without starting bash.
func TestHangupBeforeShellPreventsShellViaTombstone(t *testing.T) {
	dir := t.TempDir()
	oldProc, oldSessions := procDir, sessionDir
	procDir, sessionDir = filepath.Join(dir, "proc"), filepath.Join(dir, "sessions")
	defer func() { procDir, sessionDir = oldProc, oldSessions }()

	if err := hangup("early-1"); err != nil {
		t.Fatalf("hangup before shell: %v", err)
	}
	file, hungUp, err := registerSession("early-1", 1234)
	if err != nil {
		t.Fatalf("registerSession after early hangup: %v", err)
	}
	if !hungUp || file != "" {
		t.Errorf("expected hungUp=true after early hangup, got hungUp=%v file=%q", hungUp, file)
	}
	if entries, _ := os.ReadDir(sessionDir); len(entries) != 0 {
		t.Errorf("leftover files in sessionDir after tombstone handshake: %v", entries)
	}
}

// Session files record <pid> <starttime>; under PID reuse, hangup,
// ownSession, and sessionStates do not confuse a new process with a
// dead session, dead session files are removed, zombies are skipped,
// and a parent==pid loop in /proc cannot hang ownSession.
func TestSessionStartTimeGuardsAgainstPIDReuseAndLoops(t *testing.T) {
	dir := t.TempDir()
	oldProc, oldSessions := procDir, sessionDir
	procDir, sessionDir = filepath.Join(dir, "proc"), filepath.Join(dir, "sessions")
	defer func() { procDir, sessionDir = oldProc, oldSessions }()

	// Register a session with starttime from /proc.
	fakeFullProcStat(t, 500, 1, 500, 'S', 1111, "-bash")
	file, hungUp, err := registerSession("sess-1", 500)
	if err != nil || hungUp {
		t.Fatalf("registerSession: %v (hungUp=%v)", err, hungUp)
	}
	data, err := os.ReadFile(file)
	if err != nil || string(data) != "500 1111" {
		t.Fatalf("session file holds %q (%v), want %q", data, err, "500 1111")
	}

	// Zombies and dead processes are skipped by sessionMembers.
	fakeFullProcStat(t, 501, 500, 500, 'Z', 1112, "defunct")
	fakeFullProcStat(t, 502, 500, 500, 'X', 1113, "dead")
	if got := sessionMembers(500); !reflect.DeepEqual(got, []int{500}) {
		t.Errorf("sessionMembers included zombies/dead: %v", got)
	}

	// PID 500 is reused with a different starttime (2222) and runs claude.
	fakeFullProcStat(t, 500, 1, 500, 'S', 2222, "claude")
	self := os.Getpid()
	fakeFullProcStat(t, self, 500, 500, 'S', 2223, "supervisor")

	// ownSession must NOT match sess-1 because starttime changed.
	if id, err := ownSession(); err == nil || id != "" {
		t.Errorf("ownSession matched reused PID: %q (%v)", id, err)
	}
	// leaderReused must detect the reuse so hangup does not kill the new process.
	if !leaderReused(sessionRecord{pid: 500, startTime: 1111, hasStart: true}) {
		t.Error("leaderReused did not detect PID reuse")
	}
	// sessionStates must drop and remove the stale session file on PID reuse.
	if got, err := sessionStates(); err != nil || len(got) != 0 {
		t.Errorf("sessionStates reported reused session: %+v (%v)", got, err)
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		t.Errorf("stale session file was not removed on PID reuse: %v", err)
	}

	// Normal shell exit: session file is removed when no processes remain.
	fakeFullProcStat(t, 600, 1, 600, 'S', 3333, "-bash")
	file2, _, err := registerSession("sess-2", 600)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := sessionStates(); err != nil || len(got) != 1 || got[0].ID != "sess-2" {
		t.Fatalf("expected live sess-2, got %+v (%v)", got, err)
	}
	os.RemoveAll(filepath.Join(procDir, "600"))
	if got, err := sessionStates(); err != nil || len(got) != 0 {
		t.Errorf("expected empty sessions after shell exit, got %+v (%v)", got, err)
	}
	if _, err := os.Lstat(file2); !os.IsNotExist(err) {
		t.Errorf("session file was not removed after shell exit: %v", err)
	}

	// parent == pid loop in /proc must terminate ownSession cleanly.
	fakeFullProcStat(t, self, self, self, 'S', 4444, "supervisor")
	if id, err := ownSession(); err == nil || id != "" {
		t.Errorf("ownSession with self-parent loop returned %q (%v)", id, err)
	}
}

// A transient failure reading /proc or a leader's stat file must not
// delete recorded session files, and tracking recovers once /proc is
// readable again.
func TestSessionStatesPreservesRecordsWhenProcUnavailable(t *testing.T) {
	dir := t.TempDir()
	oldProc, oldSessions := procDir, sessionDir
	procDir, sessionDir = filepath.Join(dir, "proc"), filepath.Join(dir, "sessions")
	defer func() { procDir, sessionDir = oldProc, oldSessions }()

	fakeFullProcStat(t, 700, 1, 700, 'S', 5555, "-bash")
	file, _, err := registerSession("sess-live", 700)
	if err != nil {
		t.Fatal(err)
	}

	// Missing procDir: returns an error and preserves the session record.
	savedProc := procDir
	procDir = filepath.Join(dir, "missing-proc")
	if got, err := sessionStates(); err == nil || len(got) != 0 {
		t.Fatalf("with missing procDir, sessionStates returned %+v, %v; want error", got, err)
	}
	if _, err := os.Lstat(file); err != nil {
		t.Fatalf("missing procDir deleted live session file: %v", err)
	}

	// Unreadable leader stat file: returns an error and preserves the session record.
	procDir = savedProc
	statPath := filepath.Join(procDir, "700", "stat")
	if err := os.Chmod(statPath, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(statPath, 0o644) })
	if got, err := sessionStates(); err == nil || len(got) != 0 {
		t.Fatalf("with unreadable stat file, sessionStates returned %+v, %v; want error", got, err)
	}
	if _, err := os.Lstat(file); err != nil {
		t.Fatalf("unreadable stat file deleted live session file: %v", err)
	}

	// Once readable again, the preserved session is reported normally.
	if err := os.Chmod(statPath, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := sessionStates()
	if err != nil || len(got) != 1 || got[0].ID != "sess-live" {
		t.Fatalf("after recovery, sessionStates returned %+v, %v; want [sess-live]", got, err)
	}
}

// PID 1 does not install a SIGTERM or SIGINT handler (so a UID-1000
// process cannot kill PID 1 with kill -TERM 1), and daemon errors on
// the report stream use fixed canonical tokens.
func TestRunDoesNotTrapSIGTERMAndUsesCanonicalDaemonErrors(t *testing.T) {
	source, err := os.ReadFile("run.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	if strings.Contains(text, "SIGINT") || strings.Contains(text, "signal.Notify(stop") {
		t.Error("run.go installs a SIGTERM/SIGINT exit handler on PID 1")
	}
	if strings.Contains(text, `"it exited: "`) {
		t.Error("run.go emits non-canonical exit status text on the report stream")
	}

	d := &daemon{name: sandbox.BrowserTitle, readinessPort: 1}
	d.set(nil, "it did not start")
	if got := d.state(); got.Ready || got.Error != "it did not start" {
		t.Errorf("failed start state = %+v", got)
	}
	d.set(nil, "it exited")
	if got := d.state(); got.Ready || got.Error != "it exited" {
		t.Errorf("exited state = %+v", got)
	}
}

// Both Web Test Browser daemons (the user's on 9222 and the agent's on
// 9223) run with separate home, temp, XDG, and profile directories under
// SupervisorDir so neither /workspace nor top-level /tmp is written to
// by Chromium and their windows stay isolated.
func TestBrowserDaemonIsolatesFilesUnderSupervisorDir(t *testing.T) {
	t.Setenv("HOME", sandbox.HomePath)
	t.Setenv("TMPDIR", sandbox.TmpPath)
	t.Setenv("XDG_CONFIG_HOME", "/workspace/.config")
	t.Setenv("XDG_CACHE_HOME", "/workspace/.cache")

	uaAMD64 := browserUserAgent("156.0.7103.59\n", "amd64")
	if !strings.Contains(uaAMD64, "(X11; Linux x86_64)") || !strings.Contains(uaAMD64, "(KHTML, like Gecko) Chrome/156.0.0.0") || strings.Contains(uaAMD64, "Headless") {
		t.Errorf("browserUserAgent(amd64) = %q", uaAMD64)
	}
	uaARM64 := browserUserAgent("156.0.7103.59\n", "arm64")
	if !strings.Contains(uaARM64, "(X11; Linux aarch64)") || !strings.Contains(uaARM64, "(KHTML, like Gecko) Chrome/156.0.0.0") || strings.Contains(uaARM64, "Headless") {
		t.Errorf("browserUserAgent(arm64) = %q", uaARM64)
	}

	user := newBrowserDaemon(userBrowserDir, sandbox.BrowserPort, uaARM64)
	agent := newBrowserDaemon(agentBrowserDir, sandbox.AgentBrowserPort, uaARM64)
	if user.dir == agent.dir {
		t.Fatalf("user and agent browser daemons share working dir %q", user.dir)
	}
	for _, tc := range []struct {
		label string
		d     *daemon
		root  string
		port  int
	}{
		{"user", user, userBrowserDir, sandbox.BrowserPort},
		{"agent", agent, agentBrowserDir, sandbox.AgentBrowserPort},
	} {
		if !strings.HasPrefix(tc.d.dir, tc.root+"/") || !strings.HasPrefix(tc.d.dir, browserDir+"/") {
			t.Errorf("%s browser working directory = %q, want under %q", tc.label, tc.d.dir, tc.root)
		}
		if tc.d.readinessPort != tc.port {
			t.Errorf("%s browser readinessPort = %d, want %d", tc.label, tc.d.readinessPort, tc.port)
		}
		gotEnv := map[string]string{}
		for _, entry := range tc.d.env {
			k, v, ok := strings.Cut(entry, "=")
			if ok {
				gotEnv[k] = v
			}
		}
		for _, key := range []string{"HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_CACHE_HOME"} {
			if !strings.HasPrefix(gotEnv[key], tc.root+"/") {
				t.Errorf("%s browser env %s = %q, want under %q", tc.label, key, gotEnv[key], tc.root)
			}
		}
		joined := strings.Join(tc.d.command, " ")
		if len(tc.d.command) == 0 || tc.d.command[0] != "chromium" {
			t.Errorf("%s browser command starts with %q, want chromium directly", tc.label, tc.d.command)
		}
		_, _, profileDir := browserDirs(tc.root)
		portText := strconv.Itoa(tc.port)
		for _, want := range []string{
			"--user-data-dir=" + profileDir,
			"--disable-background-networking",
			"--disable-breakpad",
			"--remote-debugging-port=" + portText,
			"--remote-allow-origins=http://127.0.0.1:" + portText,
			"--user-agent=" + uaARM64,
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s browser command lacks %q: %s", tc.label, want, joined)
			}
		}
	}

	// browserState reports ready only when every daemon accepts connections.
	ln1, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln1.Close()
	ln2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	d1 := &daemon{name: sandbox.BrowserTitle, readinessPort: ln1.Addr().(*net.TCPAddr).Port}
	d2 := &daemon{name: sandbox.BrowserTitle, readinessPort: ln2.Addr().(*net.TCPAddr).Port}
	d1.set(&os.Process{}, "")
	d2.set(nil, "it did not start")
	if got := browserState(d1, d2); got.Ready || got.Error != "it did not start" {
		t.Errorf("browserState with second daemon down = %+v, want not ready", got)
	}
	d2.set(&os.Process{}, "")
	if got := browserState(d1, d2); !got.Ready || got.Error != "" {
		t.Errorf("browserState with both daemons listening = %+v, want ready", got)
	}
}

// The browser MCP bridge enriches initialize instructions and tab-related
// tool descriptions with guidance to close tabs after use to release
// memory, leaves unrelated tools, error responses, and tool calls alone,
// and uses no app or host words.
func TestBrowserBridgeSuggestsClosingTabsAfterUse(t *testing.T) {
	for _, re := range []*struct {
		name string
		hit  []string
	}{
		{"describesWhereAnAgentWorks", describesWhereAnAgentWorks.FindAllString(browserTabWords, -1)},
		{"notAnAgentsWords", notAnAgentsWords.FindAllString(browserTabWords, -1)},
		{"howAHandIsShown", howAHandIsShown.FindAllString(browserTabWords, -1)},
	} {
		if len(re.hit) != 0 {
			t.Errorf("browserTabWords matched %s: %q in %q", re.name, re.hit, browserTabWords)
		}
	}

	var (
		closeMu    sync.Mutex
		closedIDs  []string
	)
	cdpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/json/list":
			json.NewEncoder(w).Encode([]map[string]any{
				{"id": "PAGE1", "type": "page"},
				{"id": "UI1", "type": "browser_ui"},
				{"id": "../evil", "type": "page"},
				{"id": "PAGE2", "type": "page"},
			})
		case strings.HasPrefix(r.URL.Path, "/json/close/"):
			closeMu.Lock()
			closedIDs = append(closedIDs, strings.TrimPrefix(r.URL.Path, "/json/close/"))
			closeMu.Unlock()
			w.Write([]byte("Target is closing"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer cdpSrv.Close()
	cdpPort := cdpSrv.Listener.Addr().(*net.TCPAddr).Port

	b := newBrowserBridge(func() { closeBrowserPages(cdpPort) })

	// 1. initialize without existing instructions.
	b.noteRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\": 1 ,\"method\":\"initialize\",\"params\":{}}\n"))
	initReply := b.rewriteResponse([]byte("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\",\"serverInfo\":{\"name\":\"Playwright\"}}}\n"))
	var initMsg struct {
		Result struct {
			Instructions string `json:"instructions"`
		} `json:"result"`
	}
	if err := json.Unmarshal(initReply, &initMsg); err != nil {
		t.Fatalf("unmarshaling rewritten initialize reply: %v (%s)", err, initReply)
	}
	if initMsg.Result.Instructions != browserTabWords {
		t.Errorf("initialize instructions = %q, want %q", initMsg.Result.Instructions, browserTabWords)
	}
	if !bytes.HasSuffix(initReply, []byte("\n")) {
		t.Errorf("rewritten initialize reply lost trailing newline: %q", initReply)
	}

	// 2. initialize with pre-populated instructions appends cleanly.
	b.noteRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\":\"init-2\",\"method\":\"initialize\",\"params\":{}}\n"))
	initReply2 := b.rewriteResponse([]byte("{\"jsonrpc\":\"2.0\",\"id\":\"init-2\",\"result\":{\"instructions\":\"Existing note.\"}}\n"))
	initMsg.Result.Instructions = ""
	if err := json.Unmarshal(initReply2, &initMsg); err != nil {
		t.Fatalf("unmarshaling second initialize reply: %v", err)
	}
	if want := "Existing note.\n\n" + browserTabWords; initMsg.Result.Instructions != want {
		t.Errorf("appended initialize instructions = %q, want %q", initMsg.Result.Instructions, want)
	}

	// 3. tools/list enriches browser_navigate, browser_tabs, and browser_close,
	//    leaves other tools untouched, and does not HTML-escape text.
	b.noteRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n"))
	listLine := []byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[` +
		`{"name":"browser_navigate","description":"Navigate to a URL"},` +
		`{"name":"browser_tabs","description":"List, create, close, or select a browser tab."},` +
		`{"name":"browser_close","description":"Close the page"},` +
		`{"name":"browser_click","description":"Perform click on a web page <btn>"}` +
		`]}}` + "\n")
	listReply := b.rewriteResponse(listLine)
	if bytes.Contains(listReply, []byte(`\u003c`)) {
		t.Errorf("rewritten tools/list HTML-escaped output: %s", listReply)
	}
	var listMsg struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listReply, &listMsg); err != nil {
		t.Fatalf("unmarshaling rewritten tools/list: %v (%s)", err, listReply)
	}
	descs := map[string]string{}
	for _, tool := range listMsg.Result.Tools {
		descs[tool.Name] = tool.Description
	}
	for name, wantPrefix := range map[string]string{
		"browser_navigate": "Navigate to a URL. " + browserTabWords,
		"browser_tabs":     "List, create, close, or select a browser tab. " + browserTabWords,
		"browser_close":    "Close the page. " + browserTabWords,
	} {
		if descs[name] != wantPrefix {
			t.Errorf("%s description = %q, want %q", name, descs[name], wantPrefix)
		}
	}
	if descs["browser_click"] != "Perform click on a web page <btn>" {
		t.Errorf("browser_click description changed to %q", descs["browser_click"])
	}

	// 4. Error responses and non-browser_close tools/call responses pass through untouched.
	b.noteRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\"}\n"))
	errLine := []byte("{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{\"code\":-32000,\"message\":\"boom\"}}\n")
	if got := b.rewriteResponse(errLine); !bytes.Equal(got, errLine) {
		t.Errorf("error reply was modified: %s", got)
	}
	b.noteRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"browser_navigate\"}}\n"))
	callLine := []byte("{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n")
	if got := b.rewriteResponse(callLine); !bytes.Equal(got, callLine) {
		t.Errorf("tools/call reply was modified: %s", got)
	}

	// 5. browser_close triggers closeBrowserPages only on non-error replies,
	//    closing only valid page targets and leaving the reply text untouched.
	b.noteRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"browser_close\",\"arguments\":{}}}\n"))
	b.rewriteResponse([]byte("{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"err\"}],\"isError\":true}}\n"))
	b.noteRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"browser_close\",\"arguments\":{}}}\n"))
	b.rewriteResponse([]byte("{\"jsonrpc\":\"2.0\",\"id\":6,\"error\":{\"code\":-32000,\"message\":\"fail\"}}\n"))
	closeMu.Lock()
	if len(closedIDs) != 0 {
		t.Errorf("failed browser_close closed targets %q", closedIDs)
	}
	closeMu.Unlock()

	b.noteRequest([]byte("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"browser_close\",\"arguments\":{}}}\n"))
	okClose := []byte("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"No open tabs.\"}]}}\n")
	if got := b.rewriteResponse(okClose); !bytes.Equal(got, okClose) {
		t.Errorf("browser_close reply was modified: %s", got)
	}
	closeMu.Lock()
	gotClosed := append([]string(nil), closedIDs...)
	closeMu.Unlock()
	if want := []string{"PAGE1", "PAGE2"}; !reflect.DeepEqual(gotClosed, want) {
		t.Errorf("browser_close closed targets %q, want %q", gotClosed, want)
	}
}

func TestPasteImage(t *testing.T) {
	orig := pasteDir
	pasteDir = filepath.Join(t.TempDir(), "paste")
	t.Cleanup(func() { pasteDir = orig })

	png := []byte("\x89PNG\r\n\x1a\npayload")
	var out1, out2 bytes.Buffer
	if err := pasteImage(".png", bytes.NewReader(png), &out1); err != nil {
		t.Fatalf("first pasteImage: %v", err)
	}
	if err := pasteImage(".png", bytes.NewReader(png), &out2); err != nil {
		t.Fatalf("second pasteImage: %v", err)
	}
	p1, p2 := strings.TrimSpace(out1.String()), strings.TrimSpace(out2.String())
	if p1 == "" || p2 == "" || p1 == p2 {
		t.Fatalf("pasteImage paths = %q, %q; want two distinct paths", p1, p2)
	}
	for _, p := range []string{p1, p2} {
		if filepath.Dir(p) != pasteDir {
			t.Errorf("path %q is outside %q", p, pasteDir)
		}
		base := filepath.Base(p)
		if !strings.HasPrefix(base, "image-") || !strings.HasSuffix(base, ".png") || sandbox.ShellWord(p) != p {
			t.Errorf("unexpected pasted filename %q", p)
		}
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("stat %q: %v", p, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("mode of %q = %o, want 0600", p, mode)
		}
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, png) {
			t.Errorf("contents of %q = %q (%v), want %q", p, got, err, png)
		}
	}

	// Reject invalid extensions, empty input, and oversized input without leaving files behind.
	pasteDir = filepath.Join(t.TempDir(), "rejected")
	for _, badExt := range []string{"", ".txt", ".PNG", "../.png", ".png/../../x"} {
		if err := pasteImage(badExt, bytes.NewReader(png), &bytes.Buffer{}); err == nil {
			t.Errorf("pasteImage(%q) succeeded, want error", badExt)
		}
	}
	if err := pasteImage(".png", bytes.NewReader(nil), &bytes.Buffer{}); err == nil {
		t.Error("pasteImage accepted empty input")
	}
	oversized := make([]byte, sandbox.MaxPasteImageBytes+1)
	if err := pasteImage(".png", bytes.NewReader(oversized), &bytes.Buffer{}); err == nil {
		t.Error("pasteImage accepted oversized input")
	}
	if entries, err := os.ReadDir(pasteDir); err == nil && len(entries) != 0 {
		t.Errorf("rejected pasteImage left files behind: %v", entries)
	}
}
