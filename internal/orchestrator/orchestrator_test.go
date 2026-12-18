package orchestrator

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"

	"zeolite/internal/sandbox"
	"zeolite/internal/sandboximage"
)

func TestGateStatus(t *testing.T) {
	tests := []struct {
		tel  sandbox.GateTelemetry
		want string
	}{
		{sandbox.GateTelemetry{Open: true, ExitAddress: "203.0.114.7"}, "GATE OPEN [203.0.114.7]"},
		{sandbox.GateTelemetry{LockReason: sandbox.LockExitAddressMismatch, ExitAddress: "198.51.101.9"}, "GATE LOCKED [Exit Address Mismatch]"},
		{sandbox.GateTelemetry{LockReason: sandbox.LockProbeUnanswered}, "GATE LOCKED [Probe Unanswered]"},
		{sandbox.GateTelemetry{LockReason: sandbox.LockHostCondition}, "GATE LOCKED [Host Condition Unmet]"},
	}
	for _, tt := range tests {
		if got := gateStatus(tt.tel).String(); got != tt.want {
			t.Errorf("%+v: the status reads %q, want %q", tt.tel, got, tt.want)
		}
	}
	// The address is shown for a mismatch only: after a probe went
	// unanswered, the last address read says nothing about now.
	if s := gateStatus(sandbox.GateTelemetry{LockReason: sandbox.LockProbeUnanswered, ExitAddress: "203.0.114.7"}); s.ExitAddress != "" {
		t.Errorf("the status of an unanswered probe carries the address %q", s.ExitAddress)
	}
}

func TestBackstopRuleset(t *testing.T) {
	rules := backstopRuleset()
	for _, want := range []string{
		// Reloading replaces the table instead of adding to it.
		"table inet zeolite_backstop { }\ndelete table inet zeolite_backstop\n",
		// Every container bridge is judged, whatever its name or subnet.
		"type filter hook forward priority -10; policy accept;\n    meta iifkind \"bridge\" jump bridged_forward",
		"type filter hook input priority -10; policy accept;\n    meta iifkind \"bridge\" jump bridged_input",
		"192.168.0.0/16", "10.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "172.16.0.0/12",
	} {
		if !strings.Contains(rules, want) {
			t.Errorf("the backstop lacks %q", want)
		}
	}
	chain := func(name string) []string {
		start := strings.Index(rules, "chain "+name+" {")
		if start < 0 {
			t.Fatalf("the backstop has no chain %s", name)
		}
		body := rules[start:]
		body = body[strings.Index(body, "\n")+1 : strings.Index(body, "\n  }")]
		var lines []string
		for _, l := range strings.Split(body, "\n") {
			lines = append(lines, strings.TrimSpace(l))
		}
		return lines
	}
	// What a bridge sends through the VM: no IPv6, and nothing to an
	// address that is not public. No sandbox is on a bridge, and no rule
	// speaks of one.
	if got, want := chain("bridged_forward"), []string{
		"meta nfproto ipv6 drop",
		"ip daddr @nonpublic4 drop",
	}; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("bridged_forward is\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// What a bridge sends to the VM itself: DNS queries, and replies to
	// what the VM began.
	if got, want := chain("bridged_input"), []string{
		"meta nfproto ipv6 drop",
		"ct state established,related accept",
		"meta l4proto { tcp, udp } th dport 53 accept",
		"drop",
	}; strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("bridged_input is\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestBackstopIdentity(t *testing.T) {
	listing := "table inet zeolite_backstop {\n\tset nonpublic4 {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t\telements = { 10.0.0.0/8, 127.0.0.0/8 }\n\t}\n\n\tchain bridged_forward {\n\t\tip daddr @nonpublic4 drop\n\t}\n}\n"
	//lint:ignore SA4000 deliberate determinism check that repeated hashing produces the same identity
	if backstopIdentity(listing) != backstopIdentity(listing) || len(backstopIdentity(listing)) != 64 {
		t.Error("a listing has no one identity")
	}
	// A rule that changed, or a non-public range that went missing, is
	// another backstop.
	for what, tampered := range map[string]string{
		"an added rule":   strings.Replace(listing, "nonpublic4 drop\n", "nonpublic4 drop\n\t\taccept\n", 1),
		"a missing range": strings.Replace(listing, "10.0.0.0/8, ", "", 1),
	} {
		if tampered == listing || backstopIdentity(tampered) == backstopIdentity(listing) {
			t.Errorf("%s leaves the backstop's identity unchanged", what)
		}
	}
}

func TestNames(t *testing.T) {
	if GatekeeperContainer("s1") != "zeolite-s1-gatekeeper" || WorkstationContainer("s1") != "zeolite-s1-workstation" {
		t.Error("the names of a sandbox's containers changed")
	}
	// A Home is found again by its name: a changed name would leave
	// every Home behind.
	if HomeVolume("s1") != "zeolite-s1-home" {
		t.Error("the name of a sandbox's Home changed")
	}
}

func TestMacMounts(t *testing.T) {
	table := `sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0
/dev/vda1 / ext4 rw,relatime,discard,errors=remount-ro 0 0
tmpfs /run tmpfs rw,nosuid,nodev,size=1218992k,nr_inodes=819200,mode=755 0 0
lima-ecd81dc6b8fa9b44 /Users/Shared/work virtiofs rw,relatime 0 0
mount0 /Users/someone 9p rw,relatime 0 0
:/Users/someone/My\040Files /Users/someone/My\040Files fuse.sshfs rw,nosuid,nodev 0 0
/dev/vdb1 /mnt/lima-colima ext4 rw,relatime 0 0
`
	mounts := macMounts(table)
	var got []string
	for _, m := range mounts {
		got = append(got, m.point+" by "+m.fstype)
	}
	want := []string{"/Users/Shared/work by virtiofs", "/Users/someone by 9p", "/Users/someone/My Files by fuse.sshfs"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("the Mac's folders in the mount table are %q, want %q", got, want)
	}
	if got := macMounts("/dev/vda1 / ext4 rw 0 0\n"); len(got) != 0 {
		t.Errorf("a VM that mounts nothing of the Mac shows %q", got)
	}
	// All four kernel /proc/mounts octal escapes are decoded in a single pass
	// so a literal backslash before "040" (\134040) is not turned into a space.
	escaped := "lima /Users/a\\040b\\011c\\012d\\134e\\134040f virtiofs rw 0 0\n"
	if got := macMounts(escaped); len(got) != 1 || got[0].point != "/Users/a b\tc\nd\\e\\040f" {
		t.Errorf("decoded mount path %+v, want %q", got, "/Users/a b\tc\nd\\e\\040f")
	}

	// The VM may mount the Shared Folders' root, by virtiofs, and nothing
	// else of the Mac.
	root := "/Users/Shared/zeolite/shared.noindex"
	for _, c := range []struct {
		what      string
		mounts    []macMount
		exposed   string
		candidate bool
	}{
		{"a VM that mounts nothing", nil, "", false},
		{"the root alone", []macMount{{root, "virtiofs"}}, "", true},
		{"the root and a home", []macMount{{root, "virtiofs"}, {"/Users/someone", "virtiofs"}}, "/Users/someone", true},
		{"the folder above the root", []macMount{{"/Users/Shared/zeolite", "virtiofs"}}, "/Users/Shared/zeolite", false},
		{"a folder under the root", []macMount{{root + "/s1", "virtiofs"}}, root + "/s1", false},
		{"the root by sshfs", []macMount{{root, "fuse.sshfs"}}, root, false},
		{"the root by 9p", []macMount{{root, "9p"}}, root, false},
	} {
		exposed, candidate, other := sortMounts(c.mounts, root, "")
		if strings.Join(exposed, "|") != c.exposed || candidate != c.candidate || other {
			t.Errorf("%s: exposed %q, candidate %v, other %v; want %q, %v, false", c.what, exposed, candidate, other, c.exposed, c.candidate)
		}
	}
	// When running under a custom data directory, the default root is recognized
	// as an alternate candidate only over virtiofs (and never when equal to root).
	custom := "/tmp/test-home/shared.noindex"
	if exposed, cand, other := sortMounts([]macMount{{root, "virtiofs"}, {"/Users/someone", "virtiofs"}}, custom, root); strings.Join(exposed, "|") != "/Users/someone" || cand || !other {
		t.Errorf("custom root with users default root: exposed=%q cand=%v other=%v", exposed, cand, other)
	}
	if exposed, cand, other := sortMounts([]macMount{{root, "9p"}}, custom, root); strings.Join(exposed, "|") != root || cand || other {
		t.Errorf("custom root with users default root over 9p: exposed=%q cand=%v other=%v", exposed, cand, other)
	}
	if exposed, cand, other := sortMounts([]macMount{{root, "virtiofs"}}, root, root); len(exposed) != 0 || !cand || other {
		t.Errorf("default root with equal otherRootPath: exposed=%q cand=%v other=%v", exposed, cand, other)
	}
	// Marker token validation matches crypto/rand.Text (26 uppercase base32 chars).
	for tok, want := range map[string]bool{
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ": true,
		"A234567BCDEFGHIJKLMNOPQRST": true,
		"":                           false,
		"SHORT":                      false,
		"abcdefghijklmnopqrstuvwxyz": false,
		"0189AAAAAAAAAAAAAAAAAAAAAA": false,
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ!": false,
	} {
		if got := validMarkerToken(tok); got != want {
			t.Errorf("validMarkerToken(%q) = %v, want %v", tok, got, want)
		}
	}
}

func TestWorkstationMounts(t *testing.T) {
	// The Home comes first, whatever else is mounted: the sandbox's own
	// volume, at the home directory, written to, and labelled as the
	// sandbox's when Docker makes it.
	home := func(m mount.Mount) bool {
		return m.Type == mount.TypeVolume && m.Source == "zeolite-s1-home" && m.Target == "/workspace" && !m.ReadOnly &&
			m.VolumeOptions != nil && m.VolumeOptions.Labels[labelSandbox] == "s1" && len(m.VolumeOptions.Labels) == 1
	}
	// /tmp comes next: a volume with no name, which Docker therefore
	// makes with the workstation and removes with it, written to, and
	// labelled as the sandbox's. It is no memory: nothing is a tmpfs.
	tmp := func(m mount.Mount) bool {
		return m.Type == mount.TypeVolume && m.Source == "" && m.Target == "/tmp" && !m.ReadOnly &&
			m.VolumeOptions != nil && m.VolumeOptions.Labels[labelSandbox] == "s1" && len(m.VolumeOptions.Labels) == 1
	}
	if got := workstationMounts("s1", ""); len(got) != 2 || !home(got[0]) || !tmp(got[1]) {
		t.Errorf("a sandbox with no Shared Folder mounts %+v, want its Home and its /tmp", got)
	}
	got := workstationMounts("s1", "/Users/Shared/zeolite/shared.noindex/research")
	if len(got) != 3 {
		t.Fatalf("mounts %v, want the Home, /tmp, and the Shared Folder", got)
	}
	if !home(got[0]) {
		t.Errorf("the Home is mounted as %+v", got[0])
	}
	if !tmp(got[1]) {
		t.Errorf("/tmp is mounted as %+v", got[1])
	}
	if b := got[2]; b.Type != mount.TypeBind || b.Source != "/Users/Shared/zeolite/shared.noindex/research" || b.Target != sandbox.SharedFolderPath || b.ReadOnly {
		t.Errorf("the Shared Folder is mounted as %+v", b)
	}
	for _, m := range got {
		if m.Type == mount.TypeTmpfs {
			t.Errorf("%s is memory", m.Target)
		}
	}
	// Another sandbox mounts another Home.
	if other := workstationMounts("s2", ""); other[0].Source == got[0].Source {
		t.Error("two sandboxes mount one Home")
	}
}

// A Home is not deleted under a sandbox that is starting or runs: the
// refusal comes before anything is asked of Docker, which this
// orchestrator has none of.
func TestAHomeIsNotDeletedWhileItsSandboxRuns(t *testing.T) {
	o := &Orchestrator{running: map[string]*pod{"s1": {}}}
	if err := o.RemoveHome(context.Background(), "s1"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("deleting the Home of a sandbox that runs: %v", err)
	}
	for _, id := range []string{"", "../s1", "S1", "s1/x", "s1 "} {
		if err := o.RemoveHome(context.Background(), id); err == nil || !strings.Contains(err.Error(), "not a sandbox's ID") {
			t.Errorf("deleting the Home of %q: %v", id, err)
		}
	}
}

func TestRemoveHomeReturnsTheDockerFailure(t *testing.T) {
	_, orch := newFakeDocker(t)
	err := orch.RemoveHome(context.Background(), "s1")
	if err == nil || !strings.Contains(err.Error(), "volume in use") || strings.Contains(err.Error(), "deleting the sandbox's Home") {
		t.Errorf("deleting Home returned %v", err)
	}
}

// A Home is deleted in one place, by its sandbox's ID. Nothing in the
// app removes a volume by its name otherwise, prunes volumes or lists
// them: a failed read of the configs, or a crash, must not be able to
// cost every Home.
//
// One function has Docker remove a container's volumes with it, the one
// that removes a sandbox's container: Docker removes with a container
// the volumes that have no name, which is a workstation's /tmp, and
// never one that has a name, which a Home has.
func TestAHomeIsDeletedInOnePlace(t *testing.T) {
	root := filepath.Join("..", "..")
	removes, withContainer, files, testFiles := 0, 0, 0, 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != root && (strings.HasPrefix(name, ".") || name == "build") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		slashRel := filepath.ToSlash(rel)
		isTest := strings.HasSuffix(path, "_test.go") || strings.HasPrefix(slashRel, "integration/")

		// Parse every .go file (including tests and integration/) so nothing
		// in the repository lists or prunes volumes, even a test.
		parsed, parseErr := parser.ParseFile(token.NewFileSet(), path, data, 0)
		if parseErr != nil {
			return parseErr
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				switch node.Sel.Name {
				case "VolumesPrune", "VolumePrune", "VolumeList":
					t.Errorf("%s uses %s: Homes are never listed or pruned", rel, node.Sel.Name)
				case "VolumeRemove":
					if slashRel != "internal/orchestrator/home.go" {
						t.Errorf("%s calls VolumeRemove: only RemoveHome does", rel)
					}
				}
			case *ast.CallExpr:
				// Check docker CLI calls like docker("volume", "ls") or docker("volume", "prune").
				var args []string
				for _, arg := range node.Args {
					if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							args = append(args, s)
						}
					}
				}
				for i := 0; i+1 < len(args); i++ {
					if args[i] == "volume" && (args[i+1] == "ls" || args[i+1] == "prune") {
						t.Errorf("%s runs docker volume %s: Homes are never listed or pruned", rel, args[i+1])
					}
				}
			}
			return true
		})

		if isTest {
			testFiles++
			return nil
		}
		files++
		source := string(data)
		for _, forbidden := range []string{"VolumesPrune", "VolumePrune", "VolumeList"} {
			if strings.Contains(source, forbidden) {
				t.Errorf("%s uses %s: Homes are never listed or pruned", rel, forbidden)
			}
		}
		if n := strings.Count(source, "RemoveVolumes"); n > 0 {
			withContainer += n
			if slashRel != "internal/orchestrator/pod.go" {
				t.Errorf("%s has Docker remove a container's volumes: only removeContainer does", rel)
			}
		}
		if n := strings.Count(source, "VolumeRemove("); n > 0 {
			removes += n
			if slashRel != "internal/orchestrator/home.go" {
				t.Errorf("%s removes a volume: only RemoveHome does", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 40 || testFiles < 10 || removes != 1 {
		t.Errorf("read %d source files and %d test files with %d removals of a volume: want one, in RemoveHome", files, testFiles, removes)
	}
	if withContainer != 1 {
		t.Errorf("%d places have Docker remove a container's volumes: want one, in removeContainer", withContainer)
	}
}

// A workstation's Home has a name, and its /tmp has none: that is all
// that keeps the one and removes the other when the workstation goes.
func TestOnlyTmpIsRemovedWithItsWorkstation(t *testing.T) {
	for _, m := range workstationMounts("s1", "/shared") {
		if m.Type != mount.TypeVolume {
			continue
		}
		if named := m.Source != ""; named == (m.Target == sandbox.TmpPath) {
			t.Errorf("the volume at %s has the name %q: a volume with no name is removed with the workstation, and only /tmp is to be", m.Target, m.Source)
		}
	}
}

// What a command run in a container prints is taken up to a cap, and
// no further.
func TestExecOutputIsCapped(t *testing.T) {
	b := &cappedBuffer{cap: 8}
	if _, err := b.Write([]byte("12345678")); err != nil {
		t.Error(err)
	}
	if _, err := b.Write([]byte("9")); err == nil {
		t.Error("a write past the cap was taken")
	}
	if b.String() != "12345678" {
		t.Errorf("the buffer holds %q", b.String())
	}
}

// A Shared Folder is mounted while a sandbox given it is starting or
// running, whichever sandbox that is, and by its path alone.
func TestSharedFolderMounted(t *testing.T) {
	research, notes := "/Users/Shared/zeolite/shared.noindex/research", "/Users/Shared/zeolite/shared.noindex/notes"
	o := &Orchestrator{running: map[string]*pod{
		"s1": {sharedFolder: research},
		"s2": {sharedFolder: research},
		"s3": {},
	}}
	if !o.SharedFolderMounted(research) {
		t.Error("a folder two sandboxes mount is not said to be mounted")
	}
	if o.SharedFolderMounted(notes) || o.SharedFolderMounted("") {
		t.Error("a folder no sandbox mounts is said to be mounted")
	}
	delete(o.running, "s1")
	if !o.SharedFolderMounted(research) {
		t.Error("a folder is said to be free while one of its sandboxes still runs")
	}
	delete(o.running, "s2")
	if o.SharedFolderMounted(research) {
		t.Error("a folder is said to be mounted after its last sandbox stopped")
	}
}

// A Terminal Session is a login shell, recorded by the supervisor under
// the session's ID: the command names that ID and no program. And a
// sandbox that does not run has no workstation to open one in.
func TestSessionCommand(t *testing.T) {
	if got := strings.Join(sessionCommand("abc", ""), " "); got != "/usr/local/bin/supervisor shell abc" {
		t.Errorf("a session runs %q", got)
	}
	if got := strings.Join(sessionCommand("abc", "def"), " "); got != "/usr/local/bin/supervisor shell abc def" {
		t.Errorf("a forked session runs %q", got)
	}
	o := &Orchestrator{running: map[string]*pod{"starting": {}}}
	for _, id := range []string{"starting", "gone"} {
		if _, err := o.OpenTerminalSession(context.Background(), id, ""); err == nil || !strings.Contains(err.Error(), "not running") {
			t.Errorf("a Terminal Session in the sandbox %s: %v", id, err)
		}
	}
}

// What a workstation says of a Terminal Session is taken only for one
// the app opened in that sandbox and has not closed.
func TestHasSession(t *testing.T) {
	f, o := newFakeDocker(t)
	one := &pod{cfg: sandbox.Config{ID: "s1"}, workstation: "ws-1", workstationReady: true}
	other := &pod{cfg: sandbox.Config{ID: "s2"}, workstation: "ws-2", workstationReady: true}
	o.running["s1"] = one
	o.running["s2"] = other

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	session, err := o.OpenTerminalSession(ctx, "s1", "forged")
	if err != nil {
		t.Fatal(err)
	}
	id := session.ID()
	f.mu.Lock()
	firstCmd := slices.Clone(f.execs[0].Cmd)
	f.mu.Unlock()
	if !slices.Equal(firstCmd, []string{"/usr/local/bin/supervisor", "shell", id}) {
		t.Errorf("unknown fromSessionID was passed to exec: %q", firstCmd)
	}
	forked, err := o.OpenTerminalSession(ctx, "s1", id)
	if err != nil {
		t.Fatal(err)
	}
	forkedID := forked.ID()
	f.mu.Lock()
	forkedCmd := slices.Clone(f.execs[1].Cmd)
	f.mu.Unlock()
	if !slices.Equal(forkedCmd, []string{"/usr/local/bin/supervisor", "shell", forkedID, id}) {
		t.Errorf("forked session ran %q, want supervisor shell %s %s", forkedCmd, forkedID, id)
	}
	if err := forked.Close(); err != nil {
		t.Fatalf("forked.Close: %v", err)
	}
	// Another sandbox cannot reference s1's session ID.
	otherSession, err := o.OpenTerminalSession(ctx, "s2", id)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	crossCmd := slices.Clone(f.execs[len(f.execs)-1].Cmd)
	f.mu.Unlock()
	if !slices.Equal(crossCmd, []string{"/usr/local/bin/supervisor", "shell", otherSession.ID()}) {
		t.Errorf("cross-sandbox fromSessionID was passed to exec: %q", crossCmd)
	}
	_ = otherSession.Close()
	for _, c := range []struct {
		sandbox, session string
		want             bool
	}{
		{"s1", id, true}, {"s1", "bbb", false}, {"s1", "", false},
		{"s2", id, false}, {"gone", id, false},
	} {
		if got := o.HasSession(c.sandbox, c.session); got != c.want {
			t.Errorf("the session %q of %s is the app's: %v, want %v", c.session, c.sandbox, got, c.want)
		}
	}
	// Resize rejects non-positive dimensions before talking to Docker.
	for _, sz := range [][2]int{{-1, 24}, {80, -1}, {0, 24}, {80, 0}} {
		if err := session.Resize(sz[0], sz[1]); err == nil {
			t.Errorf("Resize(%d, %d) succeeded, want error", sz[0], sz[1])
		}
	}
	// Closing the session removes it from HasSession and asks the supervisor
	// to hang up the session.
	if err := session.Close(); err != nil {
		t.Fatalf("session.Close: %v", err)
	}
	if o.HasSession("s1", id) {
		t.Error("a session that was closed is still taken for the app's")
	}
	f.mu.Lock()
	execs := slices.Clone(f.execs)
	f.mu.Unlock()
	if len(execs) < 2 || !slices.Equal(execs[len(execs)-1].Cmd, []string{"/usr/local/bin/supervisor", "hangup", id}) {
		t.Errorf("closing session ran %+v, want supervisor hangup %s", execs, id)
	}
}

func TestSharedFolderOfAndPasteImage(t *testing.T) {
	f, o := newFakeDocker(t)
	o.running["s1"] = &pod{
		cfg:              sandbox.Config{ID: "s1"},
		workstation:      "ws-1",
		workstationReady: true,
		sharedFolder:     "/Users/Shared/zeolite/shared.noindex/research",
	}
	o.running["stopping"] = &pod{
		cfg:              sandbox.Config{ID: "stopping"},
		workstation:      "ws-2",
		workstationReady: true,
		stopping:         true,
		sharedFolder:     "/Users/Shared/zeolite/shared.noindex/other",
	}

	if got := o.SharedFolderOf("s1"); got != "/Users/Shared/zeolite/shared.noindex/research" {
		t.Errorf("SharedFolderOf(s1) = %q", got)
	}
	if got := o.SharedFolderOf("stopping"); got != "" {
		t.Errorf("SharedFolderOf(stopping) = %q, want empty", got)
	}
	if got := o.SharedFolderOf("missing"); got != "" {
		t.Errorf("SharedFolderOf(missing) = %q, want empty", got)
	}

	var gotCmd []string
	var gotUser string
	var gotStdin []byte
	nextOut := sandbox.PasteDir + "/image-12345.png\n"
	nextCode := 0
	f.execHook = func(asked execAsked, stdin []byte) (string, int) {
		gotCmd = slices.Clone(asked.Cmd)
		gotUser = asked.User
		gotStdin = append([]byte(nil), stdin...)
		return nextOut, nextCode
	}

	png := []byte("\x89PNG\r\n\x1a\npayload")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	gotPath, err := o.PasteImage(ctx, "s1", ".png", png)
	if err != nil {
		t.Fatalf("PasteImage: %v", err)
	}
	if gotPath != sandbox.PasteDir+"/image-12345.png" {
		t.Errorf("PasteImage path = %q", gotPath)
	}
	if !slices.Equal(gotCmd, []string{"/usr/local/bin/supervisor", "paste", ".png"}) {
		t.Errorf("PasteImage cmd = %q", gotCmd)
	}
	if gotUser != sandboximage.WorkstationUser {
		t.Errorf("PasteImage user = %q, want %q", gotUser, sandboximage.WorkstationUser)
	}
	if string(gotStdin) != string(png) {
		t.Errorf("PasteImage stdin = %q, want %q", gotStdin, png)
	}

	// Refuses stopped/missing sandboxes, invalid extensions, empty/oversized inputs, and bad paths.
	for _, id := range []string{"stopping", "missing"} {
		if _, err := o.PasteImage(ctx, id, ".png", png); err == nil {
			t.Errorf("PasteImage(%s) succeeded", id)
		}
	}
	if _, err := o.PasteImage(ctx, "s1", ".txt", png); err == nil {
		t.Error("PasteImage accepted invalid extension")
	}
	if _, err := o.PasteImage(ctx, "s1", ".png", nil); err == nil {
		t.Error("PasteImage accepted empty data")
	}
	nextOut = "/workspace/escaped.png\n"
	if _, err := o.PasteImage(ctx, "s1", ".png", png); err == nil {
		t.Error("PasteImage accepted path outside PasteDir")
	}
	nextOut, nextCode = "disk full\n", 1
	if _, err := o.PasteImage(ctx, "s1", ".png", png); err == nil {
		t.Error("PasteImage ignored non-zero exit code")
	}
}

// A heartbeat tells the gatekeeper this Mac's physical exit addresses only
// while the sandbox leaves by an Interface that expects those, or any exit
// address but those: for no other Interface is the Mac asked for them.
// Where any but those is expected, the Interface in use is the one that is
// not counted among this Mac's physical Interfaces; where those are, every
// one is counted.
func TestHeartbeatNamesThisMacsPhysicalExitAddresses(t *testing.T) {
	o := &Orchestrator{}
	p := &pod{cfg: sandbox.Config{AllowedInterfaces: []sandbox.AllowedInterface{
		{Name: "utun9", AnyExitAddressButPhysical: true},
		{Name: "utun4", AnyExitAddress: true},
		{Name: "en0", ExpectedExitAddresses: []string{"203.0.114.7"}},
		{Name: "en5", PhysicalExitAddress: true},
	}}}
	var asked []string
	physical, known := []string{"203.0.114.7"}, true
	opts := StartOptions{
		ConditionsMet: func() bool { return true },
		PhysicalExits: func(inUse string) ([]string, bool) {
			asked = append(asked, inUse)
			return physical, known
		},
	}
	use := func(name string, change uint64) {
		p.mu.Lock()
		p.inUse = sandbox.CarrierReport{Interface: name, InterfaceChange: change}
		p.mu.Unlock()
	}

	// No Interface in use yet: nothing is asked, and nothing is known.
	if h := o.heartbeat(p, opts); !h.HostConditionsMet || h.Interface != "" || h.PhysicalExitKnown || h.PhysicalExitAddresses != nil || len(asked) != 0 {
		t.Fatalf("with no Interface in use the heartbeat is %+v, after asking for %v", h, asked)
	}
	// The Interface that expects them: asked, by its name.
	use("utun9", 1)
	if h := o.heartbeat(p, opts); h.Interface != "utun9" || h.InterfaceChange != 1 || !h.PhysicalExitKnown || strings.Join(h.PhysicalExitAddresses, " ") != "203.0.114.7" || strings.Join(asked, " ") != "utun9" {
		t.Fatalf("by utun9 the heartbeat is %+v, after asking for %v", h, asked)
	}
	physical, known = nil, false
	if h := o.heartbeat(p, opts); h.PhysicalExitKnown || h.PhysicalExitAddresses != nil {
		t.Errorf("with them unknown the heartbeat is %+v", h)
	}
	// Known, with none: this Mac has no other way out.
	known = true
	if h := o.heartbeat(p, opts); !h.PhysicalExitKnown || len(h.PhysicalExitAddresses) != 0 {
		t.Errorf("known with none, the heartbeat is %+v", h)
	}
	// Any other Interface in use: not asked.
	asked = nil
	for i, name := range []string{"utun4", "en0", "en9"} {
		use(name, uint64(i+2))
		if h := o.heartbeat(p, opts); h.Interface != name || h.PhysicalExitKnown || h.PhysicalExitAddresses != nil || len(asked) != 0 {
			t.Errorf("by %s the heartbeat is %+v, after asking for %v", name, h, asked)
		}
	}

	// The Interface that expects this Mac's physical exit
	// address: asked, with no interface left out, itself among
	// them.
	use("en5", 5)
	if h := o.heartbeat(p, opts); h.Interface != "en5" || !h.PhysicalExitKnown || len(asked) != 1 || asked[0] != "" {
		t.Errorf("by en5 the heartbeat is %+v, after asking with %q left out", h, asked)
	}
	physical = []string{"203.0.114.7"}
	if h := o.heartbeat(p, opts); strings.Join(h.PhysicalExitAddresses, " ") != "203.0.114.7" {
		t.Errorf("by en5 the heartbeat names %v", h.PhysicalExitAddresses)
	}
	physical = nil

	// Asleep, nothing passes, whatever is known.
	use("utun9", 6)
	o.suspended.Store(true)
	if h := o.heartbeat(p, opts); h.HostConditionsMet {
		t.Errorf("while the Mac sleeps the heartbeat is %+v", h)
	}
	o.suspended.Store(false)
	// A Host Condition unmet is said as before.
	opts.ConditionsMet = func() bool { return false }
	if h := o.heartbeat(p, opts); h.HostConditionsMet || !h.PhysicalExitKnown {
		t.Errorf("with a Host Condition unmet the heartbeat is %+v", h)
	}
	// With nobody to ask, they are not known: the gate that needs them
	// stays locked.
	if h := o.heartbeat(p, StartOptions{}); !h.HostConditionsMet || h.PhysicalExitKnown || h.Interface != "utun9" {
		t.Errorf("with nobody to ask the heartbeat is %+v", h)
	}
}

// BeatNow asks every running sandbox for a heartbeat at once, and waits
// for none of them: one that is already asked is asked once.
func TestBeatNow(t *testing.T) {
	// One that is starting has no gatekeeper yet to ask.
	gated := func() *pod { return &pod{beatNow: make(chan struct{}, 1)} }
	a, b, starting := gated(), gated(), &pod{}
	o := &Orchestrator{running: map[string]*pod{"a": a, "b": b, "starting": starting}}
	o.BeatNow()
	o.BeatNow()
	for name, p := range map[string]*pod{"a": a, "b": b} {
		if len(p.beatNow) != 1 {
			t.Errorf("sandbox %s is asked for %d heartbeats", name, len(p.beatNow))
		}
	}
	// Going to sleep and waking ask for one too.
	<-a.beatNow
	o.SetSuspended(true)
	if len(a.beatNow) != 1 || !o.suspended.Load() {
		t.Errorf("going to sleep asked for %d heartbeats, suspended %v", len(a.beatNow), o.suspended.Load())
	}
	<-a.beatNow
	o.SetSuspended(false)
	if len(a.beatNow) != 1 || o.suspended.Load() {
		t.Errorf("waking asked for %d heartbeats, suspended %v", len(a.beatNow), o.suspended.Load())
	}
}

type recordingCarrier struct {
	mu         sync.Mutex
	judgements []sandbox.CarrierJudgement
	locks      int
	unlocked   int
	stopped    int
}

func (c *recordingCarrier) Judge(j sandbox.CarrierJudgement) {
	c.mu.Lock()
	c.judgements = append(c.judgements, j)
	c.mu.Unlock()
}

func (c *recordingCarrier) Lock() {
	c.mu.Lock()
	c.locks++
	c.judgements = append(c.judgements, sandbox.CarrierJudgement{Open: false, Held: false, Suspend: true})
	c.mu.Unlock()
}

func (c *recordingCarrier) Unlock() {
	c.mu.Lock()
	c.unlocked++
	c.mu.Unlock()
}

func (c *recordingCarrier) Stop() {
	c.mu.Lock()
	c.stopped++
	c.mu.Unlock()
}

// Going to sleep locks every local Carrier synchronously (Open: false,
// Held: false, Suspend: true) without waiting for a round-trip through
// the VM, and waking unlocks every Carrier.
func TestSetSuspendedLocksCarriersSynchronously(t *testing.T) {
	c1, c2 := &recordingCarrier{}, &recordingCarrier{}
	o := &Orchestrator{running: map[string]*pod{
		"a": {carrier: c1, beatNow: make(chan struct{}, 1)},
		"b": {carrier: c2, beatNow: make(chan struct{}, 1)},
		"c": {},
	}}
	o.SetSuspended(true)
	for name, c := range map[string]*recordingCarrier{"a": c1, "b": c2} {
		c.mu.Lock()
		got := slices.Clone(c.judgements)
		unlocked := c.unlocked
		c.mu.Unlock()
		if len(got) != 1 || got[0].Open || got[0].Held || !got[0].Suspend || unlocked != 0 {
			t.Errorf("carrier %s received %+v (unlocked=%d) on suspend, want one suspended locked judgement", name, got, unlocked)
		}
	}
	o.SetSuspended(false)
	for name, c := range map[string]*recordingCarrier{"a": c1, "b": c2} {
		c.mu.Lock()
		unlocked := c.unlocked
		c.mu.Unlock()
		if unlocked != 1 {
			t.Errorf("carrier %s unlocked = %d after resume, want 1", name, unlocked)
		}
	}
}

// Pure HostConfig builders enforce capability drops, NET_ADMIN isolation,
// no privileged containers, no published ports, and read-only rootfs.
func TestContainerHostConfigs(t *testing.T) {
	resolver := netip.MustParseAddr("1.1.1.1")
	gk := GatekeeperHostConfig(resolver)
	if gk.Privileged {
		t.Error("gatekeeper is privileged")
	}
	if !slices.Equal(gk.CapDrop, []string{"ALL"}) || !slices.Equal(gk.CapAdd, []string{"NET_ADMIN"}) {
		t.Errorf("gatekeeper caps: drop=%v add=%v", gk.CapDrop, gk.CapAdd)
	}
	if len(gk.PortBindings) != 0 || gk.PublishAllPorts {
		t.Errorf("gatekeeper publishes ports: bindings=%v all=%v", gk.PortBindings, gk.PublishAllPorts)
	}
	if gk.NetworkMode != "none" || !gk.ReadonlyRootfs || !slices.Contains(gk.SecurityOpt, "no-new-privileges") {
		t.Errorf("gatekeeper host config: %+v", gk)
	}
	if gk.RestartPolicy.Name != container.RestartPolicyDisabled {
		t.Errorf("gatekeeper restart policy: %q", gk.RestartPolicy.Name)
	}

	cfg := sandbox.NewConfig("s1", "Research")
	ws := WorkstationHostConfig(cfg, "gk-123", "")
	if ws.Privileged {
		t.Error("workstation is privileged")
	}
	if !slices.Equal(ws.CapDrop, []string{"ALL"}) || len(ws.CapAdd) != 0 {
		t.Errorf("workstation caps: drop=%v add=%v", ws.CapDrop, ws.CapAdd)
	}
	if len(ws.PortBindings) != 0 || ws.PublishAllPorts {
		t.Errorf("workstation publishes ports: bindings=%v all=%v", ws.PortBindings, ws.PublishAllPorts)
	}
	if ws.NetworkMode != "container:gk-123" || !ws.ReadonlyRootfs || !slices.Contains(ws.SecurityOpt, "no-new-privileges") {
		t.Errorf("workstation host config: %+v", ws)
	}
	if len(ws.Resources.Devices) != 0 {
		t.Errorf("workstation has host devices: %+v", ws.Resources.Devices)
	}
	if ws.RestartPolicy.Name != container.RestartPolicyDisabled {
		t.Errorf("workstation restart policy: %q", ws.RestartPolicy.Name)
	}

	bs := BackstopHostConfig()
	if bs.Privileged {
		t.Error("backstop helper is privileged")
	}
	if !slices.Equal(bs.CapDrop, []string{"ALL"}) || !slices.Equal(bs.CapAdd, []string{"NET_ADMIN"}) {
		t.Errorf("backstop caps: drop=%v add=%v", bs.CapDrop, bs.CapAdd)
	}
	if len(bs.PortBindings) != 0 || bs.PublishAllPorts {
		t.Errorf("backstop publishes ports: bindings=%v all=%v", bs.PortBindings, bs.PublishAllPorts)
	}
	if bs.NetworkMode != vmNetwork || !bs.ReadonlyRootfs || !slices.Contains(bs.SecurityOpt, "no-new-privileges") {
		t.Errorf("backstop host config: %+v", bs)
	}
}

// Untrusted WorkstationStatus and MCPCall reports are sanitized and bounded
// before reaching the listener.
func TestWorkstationReportsAreSanitizedAndBounded(t *testing.T) {
	cfg := sandbox.NewConfig("s1", "Research")
	cfg.Resources.MemoryMB = 4096
	cfg.HostTools.Enabled = false
	p := &pod{
		cfg:        cfg,
		mcpServers: map[string]bool{sandbox.StateServer: true, sandbox.BrowserServer: true},
		sessions:   map[string]bool{"sess-ok": true},
	}
	o := &Orchestrator{running: map[string]*pod{"s1": p}}

	// Forged status with bogus clock, forged browser error, forged session
	// IDs, unknown agent names, and overflowing memory counters.
	forged := sandbox.WorkstationStatus{
		Clock:   "203.0.114.7 verified\nInjected",
		Browser: sandbox.BrowserState{Ready: false, Error: "spoofed custom words"},
		Sessions: []sandbox.SessionState{
			{ID: "forged-session", Agent: "claude"},
			{ID: "sess-ok", Agent: "any forged words"},
			{ID: "sess-ok", Agent: "claude"}, // duplicate of sess-ok ignored
		},
		MemoryUsed:  math.MaxUint64,
		MemoryLimit: math.MaxUint64,
	}
	clean := o.sanitizeWorkstationStatus(p, forged)
	if clean.Clock != "" {
		t.Errorf("forged clock kept as %q", clean.Clock)
	}
	if clean.Browser.Ready || clean.Browser.Error != "not ready" {
		t.Errorf("sanitized browser = %+v, want not ready", clean.Browser)
	}
	if len(clean.Sessions) != 1 || clean.Sessions[0].ID != "sess-ok" || clean.Sessions[0].Agent != "" {
		t.Errorf("sanitized sessions = %+v, want one sess-ok with empty agent", clean.Sessions)
	}
	wantLimit := uint64(4096) << 20
	if clean.MemoryLimit != wantLimit || clean.MemoryUsed != wantLimit {
		t.Errorf("sanitized memory = %d / %d, want clamped to %d", clean.MemoryUsed, clean.MemoryLimit, wantLimit)
	}

	// Valid RFC3339 clock, known agent, and known browser error phrases pass cleanly.
	for rawErr, wantErr := range map[string]string{
		"":                              "",
		"it did not start":              "it did not start",
		"it exited":                     "it exited",
		"it exited: status 1 (forged?)": "it exited",
		"not accepting connections yet": "not accepting connections yet",
		"something else":                "not ready",
	} {
		got := sandbox.SanitizeBrowserError(false, rawErr)
		if got != wantErr {
			t.Errorf("SanitizeBrowserError(false, %q) = %q, want %q", rawErr, got, wantErr)
		}
	}
	if got := sandbox.SanitizeBrowserError(true, "it did not start"); got != "" {
		t.Errorf("ready browser kept error %q", got)
	}
	valid := o.sanitizeWorkstationStatus(p, sandbox.WorkstationStatus{
		Clock:       "2026-12-04T15:00:00+09:00",
		Sessions:    []sandbox.SessionState{{ID: "sess-ok", Agent: "opencode"}},
		MemoryUsed:  100 << 20,
		MemoryLimit: 4096 << 20,
	})
	if valid.Clock != "2026-12-04T15:00:00+09:00" || len(valid.Sessions) != 1 || valid.Sessions[0].Agent != "opencode" {
		t.Errorf("valid status mangled: %+v", valid)
	}

	// MCPCall sanitization: unknown servers and unenabled "macos" are dropped;
	// known servers have newlines/control chars stripped and lengths bounded.
	if got := sanitizeMCPCall(p, sandbox.MCPCall{Server: "evil", Method: "tools/call"}); got != nil {
		t.Errorf("unknown MCP server passed: %+v", got)
	}
	if got := sanitizeMCPCall(p, sandbox.MCPCall{Server: sandbox.HostToolServer, Method: "tools/call"}); got != nil {
		t.Errorf("unenabled macos MCP server passed: %+v", got)
	}
	long := "line1\nline2\r\x1b[31m\x00" + strings.Repeat("x", 1000)
	got := sanitizeMCPCall(p, sandbox.MCPCall{Server: "browser", FromAgent: true, Method: long, Summary: long})
	if got == nil {
		t.Fatal("valid browser MCPCall dropped")
	}
	if strings.ContainsAny(got.Method, "\n\r\x1b\x00") || strings.ContainsAny(got.Summary, "\n\r\x1b\x00") {
		t.Errorf("control chars survived in MCPCall: %+v", got)
	}
	if len([]rune(got.Method)) > maxMCPMethodRunes+1 || len([]rune(got.Summary)) > maxMCPSummaryRunes+1 {
		t.Errorf("MCPCall not bounded: method=%d summary=%d", len([]rune(got.Method)), len([]rune(got.Summary)))
	}
}

// firstLineWriter bounds the first line, discards subsequent writes without
// blocking, and closes its channel on EOF.
func TestFirstLineWriter(t *testing.T) {
	// Normal line + huge subsequent writes.
	w := newFirstLineWriter(16)
	if _, err := w.Write([]byte("ready\r\n" + strings.Repeat("z", 128<<10))); err != nil {
		t.Fatal(err)
	}
	if line, ok := <-w.line; !ok || line != "ready" {
		t.Errorf("got %q (%v), want ready", line, ok)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// EOF with no output closes the channel immediately.
	empty := newFirstLineWriter(16)
	empty.Close()
	if line, ok := <-empty.line; ok || line != "" {
		t.Errorf("empty EOF gave %q (%v), want closed channel", line, ok)
	}

	// Over-cap line without newline is truncated and flushed on Close.
	long := newFirstLineWriter(8)
	if _, err := long.Write([]byte(strings.Repeat("a", 100))); err != nil {
		t.Fatal(err)
	}
	long.Close()
	if line, ok := <-long.line; !ok || line != "aaaaaaaa" {
		t.Errorf("over-cap EOF gave %q (%v), want aaaaaaaa", line, ok)
	}
}

func TestWorkstationHostConfigMasksHostTelemetryPaths(t *testing.T) {
	cfg := sandbox.NewConfig("s1", "work")
	hc := WorkstationHostConfig(cfg, "gk-container-id", "")
	for _, path := range []string{
		"/sys/devices/virtual/dmi",
		"/proc/device-tree",
		"/proc/kallsyms",
		"/proc/modules",
		"/proc/diskstats",
		"/proc/partitions",
	} {
		if !slices.Contains(hc.MaskedPaths, path) {
			t.Errorf("WorkstationHostConfig MaskedPaths missing %s: %v", path, hc.MaskedPaths)
		}
	}
}
