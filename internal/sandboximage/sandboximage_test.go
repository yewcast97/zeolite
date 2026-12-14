package sandboximage

import (
	"archive/tar"
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dockerfile is the Dockerfile of an image's context.
func dockerfile(i Image) string {
	tr := tar.NewReader(bytes.NewReader(i.Context))
	for {
		h, err := tr.Next()
		if err != nil {
			return ""
		}
		if h.Name == "Dockerfile" {
			data, _ := io.ReadAll(tr)
			return string(data)
		}
	}
}

func TestGatekeeperImage(t *testing.T) {
	img, err := Gatekeeper("aarch64")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(img.Tag, "zeolite-gatekeeper:") {
		t.Errorf("tag %q", img.Tag)
	}
	if df := dockerfile(img); !strings.Contains(df, "nftables") || !strings.Contains(df, "COPY tun /usr/local/bin/tun") || !strings.Contains(df, `ENTRYPOINT ["/usr/local/bin/gatekeeper", "run"]`) {
		t.Errorf("Dockerfile:\n%s", df)
	}
	if _, err := Gatekeeper("riscv64"); err == nil {
		t.Error("an architecture with no binary got an image")
	}
}

func TestWorkstationImage(t *testing.T) {
	arm, err := Workstation("arm64")
	if err != nil {
		t.Fatal(err)
	}
	armAlias, err := Workstation("aarch64")
	if err != nil {
		t.Fatal(err)
	}
	if arm.Tag != armAlias.Tag || !strings.HasPrefix(arm.Tag, "zeolite-workstation:") {
		t.Errorf("tags %q and %q", arm.Tag, armAlias.Tag)
	}
	amd, err := Workstation("amd64")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(amd.Tag, "zeolite-workstation:") {
		t.Errorf("amd64 tag %q", amd.Tag)
	}
	if _, err := Workstation("riscv64"); err == nil {
		t.Error("an architecture with no binary got an image")
	}

	// Context contains Dockerfile, supervisor, and profile with no duplicates.
	tr := tar.NewReader(bytes.NewReader(arm.Context))
	seen := map[string]int{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		seen[h.Name]++
	}
	for _, want := range []string{"Dockerfile", "supervisor", "profile"} {
		if seen[want] != 1 {
			t.Errorf("context has %d entries for %q, want 1", seen[want], want)
		}
	}
	if len(seen) != 3 {
		t.Errorf("unexpected context entries: %v", seen)
	}

	df := dockerfile(arm)
	for _, want := range []string{
		"RUN npm install --global @playwright/mcp@0.0.85",
		"COPY supervisor " + SupervisorPath,
		"COPY profile " + profilePath,
		"NPM_CONFIG_PREFIX=/workspace/.npm-global",
		"USER " + WorkstationUser,
		`ENTRYPOINT ["/usr/local/bin/supervisor", "run"]`,
	} {
		if !strings.Contains(df, want) {
			t.Errorf("the Dockerfile lacks %q:\n%s", want, df)
		}
	}
	if strings.Contains(df, "--create-home") {
		t.Errorf("workstation Dockerfile creates /workspace via useradd:\n%s", df)
	}

	// @playwright/mcp is installed globally before npm is redirected into
	// /workspace and before supervisor is copied, so rebuilding supervisor
	// reuses the cached apt and npm layers.
	npmIdx := strings.Index(df, "@playwright/mcp@0.0.85")
	supIdx := strings.Index(df, "COPY supervisor "+SupervisorPath)
	prefixIdx := strings.Index(df, "NPM_CONFIG_PREFIX")
	userIdx := strings.Index(df, "USER "+WorkstationUser)
	if !(npmIdx > 0 && npmIdx < supIdx && supIdx < prefixIdx && prefixIdx < userIdx) {
		t.Errorf("unexpected layer ordering in Dockerfile:\n%s", df)
	}

	// /workspace and /tmp are left empty with proper ownership/mode before USER.
	home := "RUN rm -rf /workspace && install -d -o 1000 -g 1000 -m 0755 /workspace"
	if at := strings.Index(df, home); at < 0 || at < supIdx || at > userIdx {
		t.Errorf("the Dockerfile does not empty /workspace before the switch of user:\n%s", df)
	}
	tmp := "RUN rm -rf /tmp && install -d -m 1777 /tmp"
	if at := strings.Index(df, tmp); at < 0 || at < supIdx || at > userIdx {
		t.Errorf("the Dockerfile does not empty /tmp before the switch of user:\n%s", df)
	}
}

// A workstation's user is not root and its root is read-only, so what
// its work needs of Debian's packages — build tools, Python headers,
// ssh, archive tools, and the built-in Web Test Browser — is in every
// workstation's image.
func TestEveryWorkstationImageHasWhatBuildsAndUnpacks(t *testing.T) {
	base, err := Workstation("arm64")
	if err != nil {
		t.Fatal(err)
	}
	df := dockerfile(base)
	// The packages installed before supervisor is copied into the image.
	install, _, _ := strings.Cut(df, "COPY supervisor ")
	installed := strings.Fields(install)
	for _, pkg := range []string{
		"build-essential", "chromium", "fonts-liberation", "fonts-noto-cjk",
		"python3-dev", "openssh-client", "unzip", "xz-utils",
	} {
		if !slices.Contains(installed, pkg) {
			t.Errorf("the image's own step does not install %s:\n%s", pkg, install)
		}
	}
}

// What the workstation's user installs under the home is found by a
// login shell by its name: in the places installers use, and in the one
// an installer wrote into ~/.bashrc.
func TestTheProfileFindsWhatTheUserInstalled(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash to read the profile with")
	}
	home := t.TempDir()
	file := filepath.Join(home, "profile.sh")
	if err := os.WriteFile(file, []byte(profile), 0o644); err != nil {
		t.Fatal(err)
	}
	put := func(dir, name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put(".local/bin", "agy")
	put("bin", "mine")
	put(".bun/bin", "buntool")
	put(".omp/bin", "omp")
	put(".opencode/bin", "opencode")
	put(".grok/bin", "grok")
	put(".kimi-code/bin", "kimi")
	put("elsewhere/bin", "aider")
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte(`export PATH="$HOME/elsewhere/bin:$PATH"`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Read twice, as a shell started from a shell reads it: the PATH does
	// not grow.
	script := `. "$1"; once=$PATH; . "$1"; for e in agy mine buntool omp opencode grok kimi aider nothing; do type -P "$e" >/dev/null && printf '%s ' "$e"; done; [ "$once" = "${PATH#"$HOME/elsewhere/bin:"}" ] && echo same`
	cmd := exec.Command(bash, "-c", script, "bash", file)
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "agy mine buntool omp opencode grok kimi aider same" {
		t.Errorf("a login shell finds %q", got)
	}
	if !strings.Contains(profile, `"`+npmPrefix+`/bin"`) {
		t.Error("where npm puts global packages is not on the PATH")
	}
}

// A prompt begins a line of its own: before each one the shell tells
// the terminal to begin a line where it is not at the beginning of one,
// first of what it does at a prompt, once however often the profile is
// read, and with the status of what ran kept for what a ~/.bashrc does
// there.
func TestTheProfileBeginsAPromptOnALineOfItsOwn(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash to read the profile with")
	}
	home := t.TempDir()
	file := filepath.Join(home, "profile.sh")
	if err := os.WriteFile(file, []byte(profile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".bashrc"), []byte("PROMPT_COMMAND='status=$?'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// The shell does at a prompt what PROMPT_COMMAND holds, after the
	// command before it: here one that ended with 7.
	script := `. "$1"; . "$1"; printf '%s|' "$PROMPT_COMMAND"; (exit 7); eval "$PROMPT_COMMAND"; printf '|%s' "$status"`
	cmd := exec.Command(bash, "-c", script, "bash", file)
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if want := beginLine + ";status=$?|\x1b]133;L\a|7"; string(out) != want {
		t.Errorf("at a prompt the shell does and prints %q, want %q", out, want)
	}
}

// The image tag hash frames file name and data lengths and includes file mode.
func TestImageTagFramesLengthsAndMode(t *testing.T) {
	a, err := build("repo", "FROM scratch\n", contextFile{"ab", 0o644, []byte("c")})
	if err != nil {
		t.Fatal(err)
	}
	b, err := build("repo", "FROM scratch\n", contextFile{"a", 0o644, []byte("bc")})
	if err != nil {
		t.Fatal(err)
	}
	if a.Tag == b.Tag {
		t.Errorf("tag collision between %q and %q across name/data boundary", a.Tag, b.Tag)
	}
	execMode, err := build("repo", "FROM scratch\n", contextFile{"ab", 0o755, []byte("c")})
	if err != nil {
		t.Fatal(err)
	}
	if a.Tag == execMode.Tag {
		t.Errorf("changing file mode left tag unchanged: %q", a.Tag)
	}
}
