package main

import (
	"context"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"zeolite/internal/hosttool"
	"zeolite/internal/sandbox"
	"zeolite/internal/sharedfolder"
)

func TestSharedFolderRootFollowsTheDataDirectory(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("ZEOLITE_DATA_DIR", "")
	dirs, err := dataDir()
	if err != nil {
		t.Fatal(err)
	}
	if dirs.sharedFolder != sharedfolder.DefaultRoot {
		t.Errorf("the Shared Folders' root is %s, want %s", dirs.sharedFolder, sharedfolder.DefaultRoot)
	}
	if dirs.hostTool != hosttool.DefaultRoot {
		t.Errorf("the Host Tools' root is %s, want %s", dirs.hostTool, hosttool.DefaultRoot)
	}
	// A test run's roots are its own, never the user's.
	dir := t.TempDir()
	t.Setenv("ZEOLITE_DATA_DIR", dir)
	dirs, err = dataDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "shared.noindex"); dirs.sharedFolder != want {
		t.Errorf("with ZEOLITE_DATA_DIR set the Shared Folders' root is %s, want %s", dirs.sharedFolder, want)
	}
	if want := filepath.Join(dir, "hosttool.noindex"); dirs.hostTool != want {
		t.Errorf("with ZEOLITE_DATA_DIR set the Host Tools' root is %s, want %s", dirs.hostTool, want)
	}
}

// sharedFolderImport is the package that keeps the Shared Folder on the
// Mac's disk, and sharedFolderRootName what its root is called.
const sharedFolderImport = "zeolite/internal/sharedfolder"

var sharedFolderRootName = filepath.Base(sharedfolder.DefaultRoot)

// namesTheSharedFolder says how a Go file gets at the Shared Folder on
// the Mac's disk: by importing the package that keeps it, or by naming
// its root.
func namesTheSharedFolder(t *testing.T, name string, source []byte) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, source, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	var how []string
	for _, imp := range file.Imports {
		if path, _ := strconv.Unquote(imp.Path.Value); path == sharedFolderImport {
			how = append(how, "imports "+sharedFolderImport)
		}
	}
	if strings.Contains(string(source), sharedFolderRootName) {
		how = append(how, "names "+sharedFolderRootName)
	}
	return how
}

// The app reads nothing in a Shared Folder. One package names the root,
// and makes, lists by name and deletes there without opening a file,
// which its own test holds; only this package asks it to, and only to
// pass a folder's path on to Docker and to the Host Tool Wall. No other
// code of the app can find a Shared Folder at all.
func TestOnlyTheAppReachesTheSharedFolder(t *testing.T) {
	files := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// What is built, and the tests against the VM, which use the
			// real folder as the app does.
			if name := d.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "build" || name == "integration") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		if dir == "." || dir == "internal/sharedfolder" {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		for _, how := range namesTheSharedFolder(t, path, source) {
			t.Errorf("%s %s: only the main package and internal/sharedfolder reach the Shared Folder on this Mac", path, how)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 30 {
		t.Fatalf("read %d files: the test would prove little", files)
	}
	// The search finds both ways in.
	sample := []byte("package p\nimport \"" + sharedFolderImport + "\"\nvar root = \"/Users/Shared/zeolite/" + sharedFolderRootName + "\"\nvar _ = sharedfolder.New\n")
	if got := namesTheSharedFolder(t, "sample.go", sample); len(got) != 2 {
		t.Errorf("the search found %v in a file that reaches the Shared Folder two ways", got)
	}
}

// An app run with a data directory of its own passes the user's default
// Shared Folders' root to ExposedMacFolders for marker verification and
// never exempts it by path equality when ExposedMacFolders reports it as
// exposed.
func TestATestRunVerifiesUsersSharedFolderRootViaExposedMacFolders(t *testing.T) {
	b := newTestBackend(t, func(sandbox.Update) {})
	fake := &fakeOrchestrator{
		exposed: []string{sharedfolder.DefaultRoot},
		mounted: false,
	}
	b.openVM = func(context.Context) (vmOrchestrator, error) { return fake, nil }
	b.connect(context.Background())

	if fake.lastRoot.OtherRootPath != sharedfolder.DefaultRoot {
		t.Errorf("OtherRootPath passed to ExposedMacFolders = %q, want %q", fake.lastRoot.OtherRootPath, sharedfolder.DefaultRoot)
	}
	if b.vmReady {
		t.Error("vmReady is true even though ExposedMacFolders reported an unverified default root")
	}
	if !strings.Contains(b.Runtime().Problem, sharedfolder.DefaultRoot) {
		t.Errorf("Runtime().Problem = %q, want mention of %s", b.Runtime().Problem, sharedfolder.DefaultRoot)
	}
}

// A Shared Folder is deleted by RemoveSharedFolder, by its name, and
// never while a start that mounts it is under way. It also succeeds
// when the VM is not connected.
func TestASharedFolderIsNotDeletedWhileItIsMounted(t *testing.T) {
	root := filepath.Join(t.TempDir(), "zeolite", "shared.noindex")
	b := newBackend(t.TempDir(), root, t.TempDir(), "testinstance", func(sandbox.Update) {})
	if _, err := b.folders.Prepare(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"research", "notes"} {
		if err := b.folders.Create(name); err != nil {
			t.Fatal(err)
		}
	}
	listed := func() string {
		names, err := b.SharedFolders()
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(names, " ")
	}
	if got := listed(); got != "notes research" {
		t.Fatalf("the Shared Folders are %q", got)
	}

	// A sandbox given research is starting.
	b.mounting["research"]++
	if err := b.RemoveSharedFolder("research"); err == nil || !strings.Contains(err.Error(), "Shared Folder is in use by a running sandbox") {
		t.Errorf("deleting a Shared Folder that a start is about to mount: %v", err)
	}
	if err := b.RemoveSharedFolder("notes"); err != nil {
		t.Errorf("deleting another Shared Folder meanwhile: %v", err)
	}
	if got := listed(); got != "research" {
		t.Fatalf("the Shared Folders are %q, want research alone", got)
	}
	b.mounting["research"]--
	if err := b.RemoveSharedFolder("research"); err != nil {
		t.Errorf("deleting a Shared Folder nothing mounts: %v", err)
	}
	if got := listed(); got != "" {
		t.Errorf("after both were deleted the Shared Folders are %q", got)
	}
	// And what is not a name is not a folder to delete.
	if err := b.RemoveSharedFolder("../zeolite"); err == nil {
		t.Error("a path was taken for a Shared Folder's name")
	}
}

// Deleting a Shared Folder tracks per-folder removal state so folderMu
// is released across the disk walk: a concurrent Start or delete on the
// same folder is refused, while another folder can be deleted right away.
func TestRemoveSharedFolderBlocksSameFolderWithoutHoldingLock(t *testing.T) {
	root := filepath.Join(t.TempDir(), "zeolite", "shared.noindex")
	b := newBackend(t.TempDir(), root, t.TempDir(), "testinstance", func(sandbox.Update) {})
	fake := &fakeOrchestrator{mounted: true}
	b.orch = fake
	b.vmReady = true
	b.noSharedFolder = ""
	if _, err := b.folders.Prepare(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"research", "notes"} {
		if err := b.folders.Create(name); err != nil {
			t.Fatal(err)
		}
	}

	// Mark research as mid-removal (the exact state while folders.Remove runs
	// with folderMu unlocked).
	b.folderMu.Lock()
	b.removing["research"] = true
	b.folderMu.Unlock()

	if err := b.RemoveSharedFolder("research"); err == nil || !strings.Contains(err.Error(), "already being deleted") {
		t.Errorf("concurrent delete on the same folder: %v", err)
	}
	cfg := sandbox.NewConfig("s0a1b2c3d4e", "Research")
	cfg.SharedFolder = "research"
	if err := b.Start(cfg); err == nil || !strings.Contains(err.Error(), "being deleted") {
		t.Errorf("Start on a folder being deleted: %v", err)
	}
	if fake.startCalls != 0 {
		t.Errorf("orch.Start called %d times while folder is being deleted", fake.startCalls)
	}
	// Another folder can be deleted without blocking.
	if err := b.RemoveSharedFolder("notes"); err != nil {
		t.Errorf("deleting another Shared Folder while research is removing: %v", err)
	}

	b.folderMu.Lock()
	delete(b.removing, "research")
	b.folderMu.Unlock()

	if err := b.RemoveSharedFolder("research"); err != nil {
		t.Errorf("deleting research once removal flag cleared: %v", err)
	}
}
