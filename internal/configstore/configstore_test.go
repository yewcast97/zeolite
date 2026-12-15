package configstore

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"zeolite/internal/sandbox"
)

func TestSaveAndLoad(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zeolite")
	s := Open(dir)
	if configs, err := s.Load(); err != nil || configs != nil {
		t.Fatalf("an empty store loaded %v, %v", configs, err)
	}

	a := sandbox.NewConfig("a1", "Research")
	a.AllowedInterfaces = []sandbox.AllowedInterface{
		{Name: "utun4", ExpectedExitAddresses: []string{"203.0.114.7"}},
		{Name: "en0", AnyExitAddress: true},
	}
	a.Gate = sandbox.GateConfig{
		ProbeURLs: []string{"https://probe.example.com/ip"},
		Resolver:  "9.9.9.9",
	}
	a.HostConditions = []sandbox.HostCondition{{Kind: sandbox.WiFiSSID, Value: "Office"}}
	a.Clock = sandbox.ClockPolicy{Timezone: "Europe/Berlin"}
	a.SharedFolder = "research"
	b := sandbox.NewConfig("b2", "New")
	want := []sandbox.Config{a, b}

	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := Open(dir).Load()
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("loaded\n%+v\nwant\n%+v", got, want)
	}

	// The file is the user's alone.
	info, err := os.Stat(filepath.Join(dir, "sandboxes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Errorf("the file's mode is %o", mode)
	}

	if err := s.Save(nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.Load(); len(got) != 0 {
		t.Errorf("after saving none, loaded %v", got)
	}

	// Saved configs that still carry the removed packs field load cleanly.
	withPacks := `[{"id":"s1","name":"Saved","packs":["web-test-browser"],"gate":{"probeURLs":["https://icanhazip.com"],"resolver":"1.1.1.1"},"clock":{"timezone":"UTC"},"resources":{"cpus":2,"memoryMB":4096,"shmMB":2048}}]`
	if err := os.WriteFile(filepath.Join(dir, "sandboxes.json"), []byte(withPacks), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Open(dir).Load()
	if err != nil || len(loaded) != 1 || loaded[0].ID != "s1" || loaded[0].Name != "Saved" {
		t.Errorf("loading saved config with packs field = %+v (%v)", loaded, err)
	}
}

// The app keeps no key: a Config, and whatever a Config holds, has no
// field for a variable, a key, a token or a secret, so the store's file
// has none either.
func TestAConfigHasNoPlaceForAKey(t *testing.T) {
	seen := 0
	var walk func(reflect.Type, string)
	walk = func(typ reflect.Type, where string) {
		switch typ.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
			walk(typ.Elem(), where)
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				field := typ.Field(i)
				name := where + "." + field.Name
				seen++
				for _, never := range []string{"env", "key", "token", "secret", "password", "credential"} {
					if strings.Contains(strings.ToLower(field.Name+" "+field.Tag.Get("json")), never) {
						t.Errorf("%s: a config has a place for a %s", name, never)
					}
				}
				walk(field.Type, name)
			}
		}
	}
	walk(reflect.TypeOf(sandbox.Config{}), "Config")
	if seen < 15 {
		t.Fatalf("looked at %d fields: the test would prove little", seen)
	}
}

// A file that is not valid config JSON is an error, and is left as it
// is even if Save is called before or after Load.
func TestAFileThatIsNotJSONIsNotLoaded(t *testing.T) {
	for name, bad := range map[string]string{
		"truncated JSON":   `{not json`,
		"wrong field type": `[{"id":"s1","name":"Mine","resources":{"cpus":"2"}}]`,
		"empty ID":         `[{"id":"","name":"Missing ID"}]`,
		"invalid ID":       `[{"id":"../escape","name":"Bad ID"}]`,
		"uppercase ID":     `[{"id":"S1","name":"Upper ID"}]`,
		"duplicate ID":     `[{"id":"s1","name":"First"},{"id":"s1","name":"Second"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "zeolite")
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "sandboxes.json")
			if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
				t.Fatal(err)
			}
			store := Open(dir)
			if _, err := store.Load(); err == nil {
				t.Error("an unreadable config file was loaded")
			}
			if err := store.Save([]sandbox.Config{sandbox.NewConfig("s2", "Sandbox 1")}); err == nil {
				t.Error("saved over a config file that could not be loaded")
			}
			if data, _ := os.ReadFile(path); string(data) != bad {
				t.Errorf("an unreadable config file was written again: %q", data)
			}
			// Saving without a prior Load must refuse too.
			fresh := Open(dir)
			if err := fresh.Save(nil); err == nil {
				t.Error("saved over an unreadable config file without loading first")
			}
			if data, _ := os.ReadFile(path); string(data) != bad {
				t.Errorf("Save without prior Load overwrote the file: %q", data)
			}
		})
	}
}

// Save rejects configs with invalid or duplicate IDs on a clean store,
// while still allowing incomplete Setup drafts with valid unique IDs.
func TestSaveRejectsInvalidOrDuplicateIDs(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zeolite")
	s := Open(dir)
	for name, bad := range map[string][]sandbox.Config{
		"empty ID":     {sandbox.NewConfig("", "Empty")},
		"invalid ID":   {sandbox.NewConfig("../escape", "Bad")},
		"duplicate ID": {sandbox.NewConfig("s1", "First"), sandbox.NewConfig("s1", "Second")},
	} {
		if err := s.Save(bad); err == nil {
			t.Errorf("%s: Save succeeded, want error", name)
		}
	}
	draft := sandbox.NewConfig("s1", "Incomplete Draft")
	if err := s.Save([]sandbox.Config{draft}); err != nil {
		t.Fatalf("Save rejected incomplete draft with valid ID: %v", err)
	}
	got, err := Open(dir).Load()
	if err != nil || len(got) != 1 || got[0].ID != "s1" {
		t.Fatalf("Load after saving draft = %+v (%v)", got, err)
	}
}

// Concurrent saves serialize through unique temporary files: none fails,
// every loaded file is a complete snapshot, and no temporary file stays
// behind.
func TestConcurrentSavesLeaveACompleteFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zeolite")
	s := Open(dir)
	const rounds = 40
	for round := range rounds {
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				configs := make([]sandbox.Config, 0, 40)
				for j := range 40 {
					configs = append(configs, sandbox.NewConfig(fmt.Sprintf("s%d", j), fmt.Sprintf("round %d save %d", round, i)))
				}
				errs[i] = s.Save(configs)
			}()
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d save %d failed: %v", round, i, err)
			}
		}
		got, err := s.Load()
		if err != nil {
			t.Fatalf("round %d load failed: %v", round, err)
		}
		if len(got) != 40 {
			t.Fatalf("round %d loaded %d configs, want 40", round, len(got))
		}
		firstName := got[0].Name
		for _, cfg := range got {
			if cfg.Name != firstName {
				t.Fatalf("round %d mixed snapshots: saw %q beside %q", round, cfg.Name, firstName)
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != sandboxesFile {
		t.Errorf("unexpected files left in store dir: %v", entries)
	}
}

// Concurrent saves of different snapshots never fail or leave a corrupt
// file, and whichever snapshot is written last is read back whole.
func TestConcurrentSavesOfDifferentSnapshotsStayWhole(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "zeolite")
	s := Open(dir)
	first := []sandbox.Config{sandbox.NewConfig("s1", "first")}
	second := []sandbox.Config{sandbox.NewConfig("s1", "second"), sandbox.NewConfig("s2", "created")}
	for round := range 80 {
		var wg sync.WaitGroup
		var errA, errB error
		wg.Add(2)
		go func() { defer wg.Done(); errA = s.Save(first) }()
		go func() { defer wg.Done(); errB = s.Save(second) }()
		wg.Wait()
		if errA != nil || errB != nil {
			t.Fatalf("round %d save errors: %v, %v", round, errA, errB)
		}
		got, err := s.Load()
		if err != nil {
			t.Fatalf("round %d load error: %v", round, err)
		}
		if !reflect.DeepEqual(got, first) && !reflect.DeepEqual(got, second) {
			t.Fatalf("round %d loaded %+v, want either snapshot whole", round, got)
		}
	}
	if err := s.Save(second); err != nil {
		t.Fatal(err)
	}
	got, err := Open(dir).Load()
	if err != nil || !reflect.DeepEqual(got, second) {
		t.Fatalf("after final save loaded %+v (%v), want %+v", got, err, second)
	}
}
