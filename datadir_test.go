package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/egoist/mygo"

	"zeolite/internal/configstore"
	"zeolite/internal/hosttool"
	"zeolite/internal/orchestrator"
	"zeolite/internal/sharedfolder"
)

// The data directory has one name, whoever asks: the config store, and
// the UI toolkit for what it keeps there itself.
func TestDataDirectoryIsOneDirectory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("ZEOLITE_DATA_DIR", "")
	dirs, err := dataDir()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(home, "Library", "Application Support", "zeolite"); dirs.data != want {
		t.Errorf("the data directory is %s, want %s", dirs.data, want)
	}
	if dirs.sharedFolder != sharedfolder.DefaultRoot {
		t.Errorf("the Shared Folders' root is %s, want %s", dirs.sharedFolder, sharedfolder.DefaultRoot)
	}
	if dirs.hostTool != hosttool.DefaultRoot {
		t.Errorf("the Host Tools' root is %s, want %s", dirs.hostTool, hosttool.DefaultRoot)
	}
	if toolkit, err := mygo.App.Path(mygo.PathUserData); err != nil || toolkit != dirs.data {
		t.Errorf("the UI toolkit keeps its data in %s (%v), want %s", toolkit, err, dirs.data)
	}
	if mygo.App.Name() != configstore.DirName {
		t.Errorf("the app is named %q, want %q", mygo.App.Name(), configstore.DirName)
	}
}

func TestDataDirectoryIsTheUsersAlone(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZEOLITE_DATA_DIR", dir)
	dirs, err := dataDir()
	if err != nil || dirs.data != dir {
		t.Fatalf("dataDir() = %+v, %v", dirs, err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Errorf("an existing data directory was left %o, want 700", mode)
	}
}

// A second GUI instance on the same data directory sees the exclusive
// flock already held and exits cleanly, while another instance with a
// different ZEOLITE_DATA_DIR (such as TestBuiltApp) is not blocked.
func TestInstanceLockPreventsASecondInstanceOnTheSameDataDir(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()

	release1, held, err := acquireInstanceLock(dir1)
	if err != nil || held || release1 == nil {
		t.Fatalf("first lock on dir1: held=%v err=%v", held, err)
	}
	defer release1()

	if r2, held2, err2 := acquireInstanceLock(dir1); err2 != nil || !held2 || r2 != nil {
		if r2 != nil {
			r2()
		}
		t.Fatalf("second lock on dir1 while first is held: held=%v err=%v", held2, err2)
	}

	releaseOther, heldOther, errOther := acquireInstanceLock(dir2)
	if errOther != nil || heldOther || releaseOther == nil {
		t.Fatalf("lock on separate dir2 while dir1 is held: held=%v err=%v", heldOther, errOther)
	}
	releaseOther()

	release1()
	releaseAfter, heldAfter, errAfter := acquireInstanceLock(dir1)
	if errAfter != nil || heldAfter || releaseAfter == nil {
		t.Fatalf("lock on dir1 after release: held=%v err=%v", heldAfter, errAfter)
	}
	releaseAfter()
}

// The instance key is a short deterministic lowercase hex hash of the
// canonical data directory.
func TestInstanceKeyIsDeterministicAndCanonical(t *testing.T) {
	base := t.TempDir()
	realDir := filepath.Join(base, "real")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(base, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	otherDir := filepath.Join(base, "other")
	if err := os.Mkdir(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}

	kReal := orchestrator.InstanceForDir(realDir)
	kSlash := orchestrator.InstanceForDir(realDir + string(filepath.Separator))
	kLink := orchestrator.InstanceForDir(linkDir)
	kOther := orchestrator.InstanceForDir(otherDir)

	if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(kReal) {
		t.Fatalf("InstanceForDir(%q) = %q, want 12 lowercase hex chars", realDir, kReal)
	}
	if kReal != kSlash || kReal != kLink {
		t.Errorf("canonical paths gave different instance keys: real=%q slash=%q link=%q", kReal, kSlash, kLink)
	}
	if kReal == kOther {
		t.Errorf("distinct directories produced the same instance key %q", kReal)
	}
}
