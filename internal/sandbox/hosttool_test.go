package sandbox

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestAHostToolRequestIsChecked(t *testing.T) {
	ok := []HostToolRequest{
		{Argv: []string{"ffmpeg", "-i", "in.mov", "out.mp4"}},
		{Argv: []string{"/Applications/Blender.app/Contents/MacOS/Blender", "-b"}, Dir: "scenes/one", Seconds: HostToolMaxSeconds},
		{Argv: []string{"go", "build", "./..."}, Env: map[string]string{"GOFLAGS": "-mod=mod", "CGO_ENABLED": "1"}},
		{Argv: []string{"xcodebuild", "-sdk", "iphoneos"}, Env: map[string]string{"SDKROOT": "/custom/sdk"}},
		{Argv: []string{"xcodebuild", "-sdk", "iphoneos"}, Env: map[string]string{"SDKROOT": ""}},
		{Argv: []string{"blender", "-b"}, Env: map[string]string{HostToolCyclesBinaryArchivesEnv: "0"}},
		{Argv: []string{"blender", "-b"}, Env: map[string]string{HostToolCyclesBinaryArchivesEnv: "1"}},
		{Argv: []string{"blender", "-b"}, Env: map[string]string{HostToolCyclesBinaryArchivesEnv: ""}},
		{Argv: []string{"ls"}, Dir: "a/./b"},
	}
	for _, r := range ok {
		if err := r.Check(); err != nil {
			t.Errorf("%+v is refused: %v", r, err)
		}
	}

	long := make([]string, HostToolMaxArgs+1)
	for i := range long {
		long[i] = "x"
	}
	manyEnv := make(map[string]string, HostToolMaxArgs+1)
	for i := 0; i <= HostToolMaxArgs; i++ {
		manyEnv[fmt.Sprintf("V%d", i)] = "1"
	}
	bad := []struct {
		r   HostToolRequest
		why string
	}{
		{HostToolRequest{}, "argv is empty"},
		{HostToolRequest{Argv: []string{""}}, "argv is empty"},
		{HostToolRequest{Argv: long}, "more than"},
		// env, which starts the program, would read these as its own.
		{HostToolRequest{Argv: []string{"-i", "ls"}}, "hyphen"},
		{HostToolRequest{Argv: []string{"-S", "ls -l"}}, "hyphen"},
		{HostToolRequest{Argv: []string{"DYLD_INSERT_LIBRARIES=/x.dylib", "ls"}}, "equals sign"},
		{HostToolRequest{Argv: []string{"ls", "a\x00b"}}, "NUL"},
		{HostToolRequest{Argv: []string{"ls", strings.Repeat("x", HostToolMaxArgBytes)}}, "larger than"},
		// What keeps a tool's files in its Scratch is not a request's.
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"HOME": "/Users/someone"}}, "every run"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"TMPDIR": "/tmp"}}, "every run"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"PATH": "/x"}}, "every run"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"DEVELOPER_DIR": "/x"}}, "every run"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{HostToolCacheEnv: "/x"}}, "every run"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{HostToolCyclesBinaryArchivesEnv: "invalid"}}, "must be"},
		// Nor is where bash and zsh find the Shell Startup File.
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"BASH_ENV": "/workspace/shared/mine"}}, "every run"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"ZDOTDIR": "/workspace/shared"}}, "every run"},
		{HostToolRequest{Argv: []string{"ls"}, Env: manyEnv}, "variables"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"DYLD_INSERT_LIBRARIES": "/x.dylib"}}, "loader"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"A B": "x"}}, "cannot name"},
		{HostToolRequest{Argv: []string{"ls"}, Env: map[string]string{"A": "x\x00y"}}, "NUL"},
		{HostToolRequest{Argv: []string{"ls"}, Seconds: -1}, "seconds"},
		{HostToolRequest{Argv: []string{"ls"}, Seconds: HostToolMaxSeconds + 1}, "seconds"},
		// A folder is named from the Shared Folder, and stays in it: the
		// agent is told so by the folder's path, which is what it knows.
		{HostToolRequest{Argv: []string{"ls"}, Dir: "/Users"}, "a path from /workspace/shared"},
		{HostToolRequest{Argv: []string{"ls"}, Dir: ".."}, "steps out of /workspace/shared"},
		{HostToolRequest{Argv: []string{"ls"}, Dir: "/Users"}, "slash"},
		{HostToolRequest{Argv: []string{"ls"}, Dir: ".."}, "steps out"},
		{HostToolRequest{Argv: []string{"ls"}, Dir: "a/../../b"}, "steps out"},
		{HostToolRequest{Argv: []string{"ls"}, Dir: "-C"}, "hyphen"},
		{HostToolRequest{Argv: []string{"ls"}, Dir: "a\x00"}, "NUL"},
		{HostToolRequest{Argv: []string{"ls"}, Dir: strings.Repeat("a/", HostToolMaxDirBytes)}, "longer than"},
	}
	for _, c := range bad {
		if err := c.r.Check(); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%.80q: %v, want an error about %q", c.r.Argv, err, c.why)
		}
	}
	// A valid request of worst-case escaped bytes still fits in a Link line.
	escaped := HostToolRequest{
		Argv: []string{"bash", "-c", strings.Repeat("<", HostToolMaxArgBytes-20)},
		Dir:  strings.Repeat("a", HostToolMaxDirBytes),
	}
	if err := escaped.Check(); err != nil {
		t.Fatalf("a request at its bounds was refused: %v", err)
	}
	line, err := json.Marshal(LinkRequest{ID: 1, HostTool: &escaped})
	if err != nil {
		t.Fatal(err)
	}
	if len(line)+1 > LinkMaxLine {
		t.Errorf("an encoded valid request is %d bytes, exceeding LinkMaxLine %d", len(line)+1, LinkMaxLine)
	}
}

// Host Tools run in a Shared Folder: a sandbox that has none has no Host
// Tools, and nothing is added to a Wall no tool runs under.
func TestHostToolsNeedASharedFolder(t *testing.T) {
	said := func(c Config) string {
		for _, e := range c.Validate() {
			if e.Field == FieldHostTools {
				return e.Message
			}
		}
		return ""
	}
	cfg := gated()
	if h := cfg.HostTools; h.Enabled || h.GPU || h.MacName || len(h.Applications) != 0 {
		t.Errorf("a new sandbox has Host Tools: %+v", cfg.HostTools)
	}
	cfg.HostTools.Enabled = true
	if got := said(cfg); !strings.Contains(got, "Shared Folder") {
		t.Errorf("Host Tools with no Shared Folder: %q", got)
	}
	cfg.SharedFolder = "research"
	cfg.HostTools.GPU, cfg.HostTools.MacName = true, true
	if got := said(cfg); got != "" {
		t.Errorf("Host Tools in a Shared Folder: %q", got)
	}
	cfg.HostTools.Enabled = false
	if got := said(cfg); !strings.Contains(got, "does not have") {
		t.Errorf("the GPU for Host Tools the sandbox does not have: %q", got)
	}
	cfg.HostTools = HostTools{Applications: []string{"Blender.app"}}
	if got := said(cfg); !strings.Contains(got, "does not have") {
		t.Errorf("an Allowed Application for Host Tools the sandbox does not have: %q", got)
	}
}

// An Allowed Application is the name of one folder of /Applications: it
// leads nowhere else, and is named once.
func TestAnAllowedApplicationIsOneFoldersName(t *testing.T) {
	said := func(names ...string) string {
		cfg := gated()
		cfg.SharedFolder = "research"
		cfg.HostTools = HostTools{Enabled: true, Applications: names}
		for _, e := range cfg.Validate() {
			if e.Field == FieldHostTools {
				return e.Message
			}
		}
		return ""
	}
	if got := said("Blender.app", "A Folder of Tools", "微信.app", "It's \"quoted\".app"); got != "" {
		t.Errorf("names of folders: %q", got)
	}
	for _, bad := range []string{"", ".", "..", "../Users", "Utilities/Terminal.app", "/Applications/Blender.app", "a\x00b"} {
		if got := said("Blender.app", bad); !strings.Contains(got, "is not") {
			t.Errorf("%q as an Allowed Application: %q", bad, got)
		}
		if ValidApplicationName(bad) {
			t.Errorf("%q is taken for an application's name", bad)
		}
	}
	if got := said("Blender.app", "Xcode.app", "Blender.app"); !strings.Contains(got, "twice") {
		t.Errorf("an application named twice: %q", got)
	}
}
