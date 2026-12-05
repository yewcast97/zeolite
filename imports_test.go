package main

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// startsPrograms are the packages that start a program, and what for.
var startsPrograms = map[string]string{
	"cmd/gatekeeper":     "nft, in the gatekeeper's container",
	"cmd/supervisor":     "the packs' daemons, the MCP servers an agent's client asks for and the agent an ACP Bridge's client named, in the workstation",
	"internal/carrier":   "a sandbox's Carrier, under the Carrier Wall",
	"internal/hosttool":  "a sandbox's Host Tools, under the Host Tool Wall",
	"internal/hostwatch": "ipconfig, to read the Wi-Fi network for a Host Condition, and networksetup, to read what the system calls this Mac's interfaces",
}

// networkStackImport is the network stack in which a sandbox's
// connections are ended on this Mac, gVisor's: one package may import
// it. probeImport is the package that makes a probe's request, which
// opens connections: the two that ask have it, the gatekeeper in its
// container and the Host Watchdog on this Mac.
//
// agentFilesImport is the package that deletes what agents wrote on this
// Mac's disk, by a walk that changes modes and flags on its way: the two
// that keep such a tree have it, for a Shared Folder and for a Host Tool
// Scratch.
const (
	networkStackImport = "gvisor.dev/gvisor/"
	probeImport        = "zeolite/internal/probe"
	agentFilesImport   = "zeolite/internal/agentfiles"
	mygoImport         = "github.com/egoist/mygo"
	tomlImport         = "github.com/BurntSushi/toml"
)

// sendsProbes are the packages that may import probeImport.
var sendsProbes = map[string]bool{"cmd/gatekeeper": true, "internal/hostwatch": true}

// deletesAgentFiles are the packages that may import agentFilesImport.
var deletesAgentFiles = map[string]bool{"internal/sharedfolder": true, "internal/hosttool": true}

// usesMyGo are the packages outside integration/ that may import MyGo.
var usesMyGo = map[string]bool{".": true, "internal/dashboard": true}

// allowedZeoliteImports is the inward-dependency import matrix from
// AGENTS.md. Every non-test package outside integration/ must appear
// here and may import only the zeolite/ packages listed beside it.
var allowedZeoliteImports = map[string][]string{
	"internal/sandbox":      nil,
	"internal/palette":      nil,
	"internal/cage":         nil,
	"internal/chargrid":     nil,
	"internal/agentfiles":   nil,
	"internal/pack":         {"zeolite/internal/sandbox"},
	"internal/probe":        {"zeolite/internal/sandbox"},
	"internal/sandboximage": {"zeolite/internal/sandbox", "zeolite/internal/pack"},
	"internal/orchestrator": {"zeolite/internal/sandbox", "zeolite/internal/pack", "zeolite/internal/sandboximage"},
	"internal/hostwatch":    {"zeolite/internal/sandbox", "zeolite/internal/pack", "zeolite/internal/probe"},
	"internal/viewport":     {"zeolite/internal/sandbox", "zeolite/internal/pack"},
	"internal/configstore":  {"zeolite/internal/sandbox", "zeolite/internal/pack"},
	"internal/sharedfolder": {"zeolite/internal/sandbox", "zeolite/internal/pack", "zeolite/internal/agentfiles"},
	"internal/carrier":      {"zeolite/internal/sandbox", "zeolite/internal/pack"},
	"internal/hosttool":     {"zeolite/internal/sandbox", "zeolite/internal/pack", "zeolite/internal/agentfiles"},
	"internal/link":         {"zeolite/internal/sandbox", "zeolite/internal/pack"},
	"internal/acpbridge":    {"zeolite/internal/sandbox", "zeolite/internal/pack"},
	"internal/dashboard": {
		"zeolite/internal/sandbox",
		"zeolite/internal/pack",
		"zeolite/internal/viewport",
		"zeolite/internal/palette",
		"zeolite/internal/cage",
	},
	"cmd/gatekeeper": {"zeolite/internal/sandbox", "zeolite/internal/probe"},
	"cmd/tun":        {"zeolite/internal/sandbox"},
	"cmd/supervisor": {"zeolite/internal/sandbox"},
	"cmd/carrier":    {"zeolite/internal/sandbox"},
	"cmd/appicon":    {"zeolite/internal/chargrid", "zeolite/internal/palette"},
	"cmd/masthead":   {"zeolite/internal/cage", "zeolite/internal/chargrid", "zeolite/internal/palette"},
	".": {
		"zeolite/internal/acpbridge",
		"zeolite/internal/carrier",
		"zeolite/internal/configstore",
		"zeolite/internal/dashboard",
		"zeolite/internal/hosttool",
		"zeolite/internal/hostwatch",
		"zeolite/internal/link",
		"zeolite/internal/orchestrator",
		"zeolite/internal/pack",
		"zeolite/internal/palette",
		"zeolite/internal/sandbox",
		"zeolite/internal/sharedfolder",
		"zeolite/internal/viewport",
	},
}

// checkImportRules validates every import of a non-test Go source file
// in dir against AGENTS.md's import matrix and library restrictions.
func checkImportRules(t *testing.T, dir, path string, source any) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, source, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	var violations []string
	allowed, knownPkg := allowedZeoliteImports[dir]
	if !knownPkg {
		violations = append(violations, path+": package "+dir+" is not in AGENTS.md's import matrix")
	}
	for _, imp := range file.Imports {
		p, _ := strconv.Unquote(imp.Path.Value)
		if strings.HasPrefix(p, "zeolite/") && knownPkg && !slices.Contains(allowed, p) {
			violations = append(violations, path+" imports "+p+": not allowed for "+dir)
		}
		if p == mygoImport || strings.HasPrefix(p, mygoImport+"/") {
			if !usesMyGo[dir] {
				violations = append(violations, path+" imports "+p+": only main and internal/dashboard may import MyGo")
			}
		}
		if p == tomlImport || strings.HasPrefix(p, tomlImport+"/") {
			if dir != "cmd/supervisor" {
				violations = append(violations, path+" imports "+p+": only cmd/supervisor may import the TOML library")
			}
		}
		if p == "os/exec" {
			if _, ok := startsPrograms[dir]; !ok {
				violations = append(violations, path+" imports os/exec: nothing outside startsPrograms may start a program")
			}
		}
		if strings.HasPrefix(p, networkStackImport) && dir != "cmd/carrier" {
			violations = append(violations, path+" imports "+p+": only cmd/carrier ends a sandbox's connections")
		}
		if p == probeImport && !sendsProbes[dir] {
			violations = append(violations, path+" imports "+probeImport+": only cmd/gatekeeper and internal/hostwatch send probes")
		}
		if p == agentFilesImport && !deletesAgentFiles[dir] {
			violations = append(violations, path+" imports "+agentFilesImport+": only internal/sharedfolder and internal/hosttool delete agent files")
		}
	}
	return violations
}

// Imports point inward per AGENTS.md: core packages (including chargrid)
// import no zeolite package, only main and internal/dashboard import
// MyGo, only cmd/supervisor imports TOML, only listed packages import
// os/exec, only cmd/carrier imports gVisor, only gatekeeper and
// hostwatch import probe, and only sharedfolder and hosttool import
// agentfiles.
func TestImportsPointInwardAndRespectBoundaries(t *testing.T) {
	found := map[string]bool{}
	seenDirs := map[string]bool{}
	files := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "build" || name == "integration") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		dir := filepath.ToSlash(filepath.Dir(path))
		seenDirs[dir] = true
		for _, v := range checkImportRules(t, dir, path, source) {
			t.Error(v)
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, source, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range file.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			switch {
			case p == "os/exec":
				found["exec:"+dir] = true
			case strings.HasPrefix(p, networkStackImport):
				found[networkStackImport] = true
			case p == probeImport:
				found[probeImport] = true
			case p == agentFilesImport:
				found[agentFilesImport+" in "+dir] = true
			case p == mygoImport || strings.HasPrefix(p, mygoImport+"/"):
				found["mygo:"+dir] = true
			case p == tomlImport || strings.HasPrefix(p, tomlImport+"/"):
				found[tomlImport] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 40 {
		t.Fatalf("read %d files: the test would prove little", files)
	}
	for dir := range allowedZeoliteImports {
		if !seenDirs[dir] {
			t.Errorf("package %s in allowedZeoliteImports had no non-test Go files", dir)
		}
	}
	for dir := range startsPrograms {
		if !found["exec:"+dir] {
			t.Errorf("%s starts no program: take it off the list", dir)
		}
	}
	for _, known := range []string{networkStackImport, probeImport, tomlImport} {
		if !found[known] {
			t.Errorf("nothing imports %s: the test is not reading what it should", known)
		}
	}
	for dir := range deletesAgentFiles {
		if !found[agentFilesImport+" in "+dir] {
			t.Errorf("%s does not import %s: take it off the list", dir, agentFilesImport)
		}
	}
	for dir := range usesMyGo {
		if !found["mygo:"+dir] {
			t.Errorf("%s does not import MyGo: take it off the list", dir)
		}
	}

	// Self-test: the rules catch violations of the matrix, MyGo, TOML,
	// core leaf packages, and unknown packages.
	cases := []struct {
		dir    string
		source string
		want   string
	}{
		{"internal/sandbox", `package sandbox; import _ "zeolite/internal/pack"`, "not allowed"},
		{"internal/chargrid", `package chargrid; import _ "zeolite/internal/sandbox"`, "not allowed"},
		{"internal/orchestrator", `package orchestrator; import _ "github.com/egoist/mygo"`, "MyGo"},
		{"internal/orchestrator", `package orchestrator; import _ "github.com/egoist/mygo/ui"`, "MyGo"},
		{"internal/pack", `package pack; import _ "github.com/BurntSushi/toml"`, "TOML"},
		{"internal/unknownpkg", `package unknownpkg`, "import matrix"},
		{"internal/dashboard", `package dashboard; import _ "zeolite/internal/orchestrator"`, "not allowed"},
		{"internal/dashboard", `package dashboard; import _ "os/exec"`, "os/exec"},
	}
	for _, tc := range cases {
		got := strings.Join(checkImportRules(t, tc.dir, "sample.go", tc.source), "; ")
		if !strings.Contains(got, tc.want) {
			t.Errorf("checkImportRules(%s, %q) = %q, want substring %q", tc.dir, tc.source, got, tc.want)
		}
	}
}
