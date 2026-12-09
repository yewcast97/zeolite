package pack

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"zeolite/internal/sandbox"
)

// renderTool is a user's pack.
const renderTool = `
name: render-tool
title: Render Tool
daemonProcess:
  command: [render-server, --port, "9876"]
  readinessPort: 9876
mcpBridge:
  name: render
  command: [render-mcp]
`

// named finds a pack of a catalog by its name.
func named(r *Catalog, name string) (Manifest, bool) {
	for _, m := range r.All() {
		if m.Name == name {
			return m, true
		}
	}
	return Manifest{}, false
}

func TestBuiltinPacksAreValid(t *testing.T) {
	r, err := NewCatalog()
	if err != nil {
		t.Fatal(err)
	}
	m, ok := named(r, "web-test-browser")
	if !ok {
		t.Fatalf("no web-test-browser among %d built-in packs", len(r.All()))
	}
	if m.ViewportStream.Type != StreamCDP {
		t.Errorf("its stream is %q", m.ViewportStream.Type)
	}
	audio, ok := named(r, "audio-production")
	if !ok {
		t.Fatalf("no audio-production among %d built-in packs", len(r.All()))
	}
	if audio.Title != "Audio Production" {
		t.Errorf("audio-production title = %q, want %q", audio.Title, "Audio Production")
	}
	if audio.ViewportStream.Type != StreamNone {
		t.Errorf("audio-production stream = %q, want %q", audio.ViewportStream.Type, StreamNone)
	}
	if audio.DaemonProcess != nil {
		t.Errorf("audio-production unexpectedly defines a daemonProcess: %+v", audio.DaemonProcess)
	}
	if audio.MCPBridge != nil {
		t.Errorf("audio-production unexpectedly defines an mcpBridge: %+v", audio.MCPBridge)
	}
	if got := audio.RuntimeLayer.Env["MPLBACKEND"]; got != "Agg" {
		t.Errorf("audio-production MPLBACKEND = %q, want %q", got, "Agg")
	}
	for _, pkg := range []string{"ffmpeg", "fluidsynth", "fluid-soundfont-gm", "libsox-fmt-all", "lilypond", "python3-scipy", "rubberband-cli", "sox"} {
		if !slices.Contains(audio.RuntimeLayer.Packages, pkg) {
			t.Errorf("audio-production packages missing %q", pkg)
		}
	}
	if len(audio.RuntimeLayer.Run) == 0 {
		t.Error("audio-production has no runtimeLayer.run steps")
	}
}

// manifestReferencesAgent reports any known agent term found in m's
// metadata, runtime layer, daemon command, or MCP bridge.
func manifestReferencesAgent(m Manifest) []string {
	var texts []string
	texts = append(texts, m.Name, m.Title, m.Description)
	texts = append(texts, m.RuntimeLayer.Packages...)
	texts = append(texts, m.RuntimeLayer.Run...)
	for k, v := range m.RuntimeLayer.Env {
		texts = append(texts, k, v)
	}
	for k, v := range m.RuntimeLayer.Files {
		texts = append(texts, k, v)
	}
	if m.DaemonProcess != nil {
		texts = append(texts, m.DaemonProcess.Command...)
	}
	if m.MCPBridge != nil {
		texts = append(texts, m.MCPBridge.Name)
		texts = append(texts, m.MCPBridge.Command...)
		for k, v := range m.MCPBridge.Env {
			texts = append(texts, k, v)
		}
	}
	combined := strings.Join(texts, "\n")

	var hits []string
	for _, a := range sandbox.KnownAgents {
		terms := []string{a.Executable, a.Title}
		if len(a.ACP) > 0 && a.ACP[0] != a.Executable {
			terms = append(terms, a.ACP[0])
		}
		if a.Registry.File != "" {
			terms = append(terms, a.Registry.File)
		}
		if a.Registry.Variable != "" {
			terms = append(terms, a.Registry.Variable)
		}
		for _, term := range terms {
			pat := regexp.MustCompile(`(?i)(^|[^a-z0-9])` + regexp.QuoteMeta(term) + `([^a-z0-9]|$)`)
			if pat.MatchString(combined) {
				hits = append(hits, a.Title+" ("+term+")")
				break
			}
		}
	}
	return hits
}

// No built-in pack installs an agent: an agent is its user's to install
// in the workstation, where the app finds it.
func TestNoBuiltinPackInstallsAnAgent(t *testing.T) {
	r, err := NewCatalog()
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range r.All() {
		if hits := manifestReferencesAgent(m); len(hits) > 0 {
			t.Errorf("the built-in pack %s references an agent: %v", m.Name, hits)
		}
	}
	// The check catches a pack that installs or runs a known agent even
	// under an unrelated pack name and title.
	for _, sample := range []string{
		"name: helper\ntitle: Helper\nruntimeLayer: {run: ['npm install -g claude-agent-acp']}\n",
		"name: helper\ntitle: Helper\nruntimeLayer: {packages: [opencode]}\n",
		"name: helper\ntitle: Helper\ndaemonProcess: {command: [codex, --serve], readinessPort: 8080}\n",
		"name: helper\ntitle: Helper\nruntimeLayer: {files: {'/etc/cfg': '.claude.json'}}\n",
	} {
		m, err := Parse([]byte(sample))
		if err != nil {
			t.Fatal(err)
		}
		if hits := manifestReferencesAgent(m); len(hits) == 0 {
			t.Errorf("the agent check missed %q", sample)
		}
	}
}

// A manifest cannot ask for anything to run on the Mac: the keys that
// did are gone, and unknown keys are errors.
func TestNoManifestRunsOnTheMac(t *testing.T) {
	for what, y := range map[string]string{
		"runsOn": "name: x\ntitle: X\ndaemonProcess: {runsOn: host, command: [x], readinessPort: 80}\n",
		"app":    "name: x\ntitle: X\ndaemonProcess: {command: [x], readinessPort: 80, app: /Applications/X.app}\n",
		"files":  "name: x\ntitle: X\ndaemonProcess: {command: [x], readinessPort: 80, files: {a: b}}\n",
	} {
		if _, err := Parse([]byte(y)); err == nil || !strings.Contains(err.Error(), what) {
			t.Errorf("a daemonProcess with %s: error %v, want one naming the key", what, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name, yaml, want string
	}{
		{"a misspelled key", "name: x\ntitle: X\ndeamonProcess: {}\n", "deamonProcess"},
		{"an upper-case name", "name: Web\ntitle: X\n", "name"},
		{"no title", "name: x\n", "title"},
		{"a package with a shell character", "name: x\ntitle: X\nruntimeLayer: {packages: ['curl; rm -rf /']}\n", "package name"},
		{"an env the app owns", "name: x\ntitle: X\nruntimeLayer: {env: {TZ: UTC}}\n", "set by the app"},
		{"HOME in runtimeLayer.env", "name: x\ntitle: X\nruntimeLayer: {env: {HOME: /other}}\n", "set by the app"},
		{"NPM_CONFIG_PREFIX in runtimeLayer.env", "name: x\ntitle: X\nruntimeLayer: {env: {NPM_CONFIG_PREFIX: /other}}\n", "set by the app"},
		{"NUL in runtimeLayer.env value", "name: x\ntitle: X\nruntimeLayer: {env: {FOO: \"a\\x00b\"}}\n", "control character"},
		{"control char in title", "name: x\ntitle: \"X\\nY\"\n", "control character"},
		{"control char in description", "name: x\ntitle: X\ndescription: \"desc\\r\"\n", "control character"},
		{"NUL in runtimeLayer.run", "name: x\ntitle: X\nruntimeLayer: {run: [\"echo \\x00\"]}\n", "control character"},
		{"a relative volume path", "name: x\ntitle: X\nruntimeLayer: {volumes: [{name: ue, path: opt/ue}]}\n", "absolute path"},
		{"a volume shadowing Home", "name: x\ntitle: X\nruntimeLayer: {volumes: [{name: ue, path: /workspace}]}\n", "shadows"},
		{"a volume under Home", "name: x\ntitle: X\nruntimeLayer: {volumes: [{name: ue, path: /workspace/sub}]}\n", "shadows"},
		{"a volume shadowing Shared Folder", "name: x\ntitle: X\nruntimeLayer: {volumes: [{name: ue, path: /workspace/shared}]}\n", "shadows"},
		{"a volume shadowing /tmp", "name: x\ntitle: X\nruntimeLayer: {volumes: [{name: ue, path: /tmp}]}\n", "shadows"},
		{"a volume under /tmp", "name: x\ntitle: X\nruntimeLayer: {volumes: [{name: ue, path: /tmp/sub}]}\n", "shadows"},
		{"a volume path with control char", "name: x\ntitle: X\nruntimeLayer: {volumes: [{name: ue, path: \"/opt/a\\nb\"}]}\n", "control character"},
		{"a sandbox's Home for a volume", "name: x\ntitle: X\nruntimeLayer: {volumes: [{name: zeolite-s1-home, path: /opt/home}]}\n", "Homes"},
		{"a daemon without a command", "name: x\ntitle: X\ndaemonProcess: {readinessPort: 80}\n", "command"},
		{"a daemon with empty command[0]", "name: x\ntitle: X\ndaemonProcess: {command: [''], readinessPort: 80}\n", "command is empty"},
		{"a daemon with NUL in command", "name: x\ntitle: X\ndaemonProcess: {command: [x, \"a\\x00b\"], readinessPort: 80}\n", "NUL"},
		{"a daemon without a port", "name: x\ntitle: X\ndaemonProcess: {command: [x]}\n", "readinessPort"},
		{"an mcpBridge with empty command[0]", "name: x\ntitle: X\nmcpBridge: {name: srv, command: ['']}\n", "command is empty"},
		{"an mcpBridge with HOME env", "name: x\ntitle: X\nmcpBridge: {name: srv, command: [x], env: {HOME: /tmp}}\n", "set by the app"},
		{"an image file with a relative path", "name: x\ntitle: X\nruntimeLayer: {files: {'lib/x.py': y}}\n", "absolute path"},
		{"an image file path with newline", "name: x\ntitle: X\nruntimeLayer: {files: {\"/usr/local/a\\nb\": y}}\n", "control character"},
		{"an image file path with NUL", "name: x\ntitle: X\nruntimeLayer: {files: {\"/usr/local/a\\x00b\": y}}\n", "control character"},
		{"a stream without a daemon", "name: x\ntitle: X\nviewportStream: {type: cdp_screencast, port: 9222}\n", "daemonProcess"},
		{"an unknown stream type", "name: x\ntitle: X\nviewportStream: {type: rdp}\n", "stream type"},
		{"a stream type the app never showed", "name: x\ntitle: X\ndaemonProcess: {command: [x], readinessPort: 5900}\nviewportStream: {type: vnc, port: 5900}\n", "stream type"},
	}
	for _, tt := range tests {
		_, err := Parse([]byte(tt.yaml))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %v, want one mentioning %q", tt.name, err, tt.want)
		}
	}
}

func TestLoadDir(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("render.yaml", renderTool)
	write("shadow.yaml", "name: web-test-browser\ntitle: Impostor\n")
	write("broken.yaml", "name: [\n")

	r, _ := NewCatalog()
	errs := r.LoadDir(dir)
	if len(errs) != 2 {
		t.Errorf("errors %v, want one for the shadowing pack and one for the broken file", errs)
	}
	if _, ok := named(r, "render-tool"); !ok {
		t.Error("the valid user pack was not added")
	}
	if m, _ := named(r, "web-test-browser"); m.Title != "Web Test Browser" {
		t.Errorf("a user pack replaced a built-in one: title %q", m.Title)
	}
	if errs := r.LoadDir(filepath.Join(dir, "missing")); errs != nil {
		t.Errorf("a missing directory gave %v", errs)
	}
}

func TestCheck(t *testing.T) {
	r, _ := NewCatalog()
	for _, y := range []string{
		renderTool,
		"name: other-browser\ntitle: Other Browser\ndaemonProcess: {command: [x], readinessPort: 9222}\nmcpBridge: {name: browser, command: [x]}\n",
	} {
		if err := r.add("test", []byte(y)); err != nil {
			t.Fatal(err)
		}
	}
	messages := func(c sandbox.Config) string {
		var s []string
		for _, e := range r.Check(c) {
			if e.Field != sandbox.FieldPacks {
				t.Errorf("error on field %q", e.Field)
			}
			s = append(s, e.Message)
		}
		return strings.Join(s, "\n")
	}

	c := sandbox.NewConfig("s1", "S")
	c.Packs = []string{"web-test-browser", "render-tool"}
	if got := messages(c); got != "" {
		t.Errorf("a valid selection gave %q", got)
	}
	if got := r.Enabled(c); len(got) != 2 || got[1].Name != "render-tool" {
		t.Errorf("enabled packs %v", got)
	}

	c = sandbox.NewConfig("s1", "S")
	c.Packs = []string{"web-test-browser", "other-browser", "ghost"}
	got := messages(c)
	for _, want := range []string{"both use port 9222", `MCP server named "browser"`, `no Capability Pack named "ghost"`} {
		if !strings.Contains(got, want) {
			t.Errorf("errors %q lack %q", got, want)
		}
	}
}
