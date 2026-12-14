// Package configstore keeps what the user configured in a file of the
// app's data directory: the sandboxes' configs.
package configstore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"zeolite/internal/sandbox"
)

// DirName names the app's data directory. It is the one place that
// does: the main package gives the UI toolkit the same name, so that
// what the toolkit keeps for the app lands in the same directory.
const DirName = "zeolite"

// Dir is the app's data directory, under the user's Application Support.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, DirName), nil
}

// Secure creates the data directory, for the user alone, and takes it
// from everyone else when it already exists: what it says of the user's
// sandboxes and networks is nobody else's to read.
func Secure(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// Store is the app's file in its data directory: the sandboxes'
// configs. Only the user can read it. It holds no secret: the app takes
// no API key and keeps none.
type Store struct {
	dir     string
	mu      sync.Mutex
	loaded  bool
	loadErr error
}

// sandboxesFile is the file of a Store.
const sandboxesFile = "sandboxes.json"

// Open returns the store in dir.
func Open(dir string) *Store {
	return &Store{dir: dir}
}

// Load returns the saved configs, none when nothing was saved yet.
func (s *Store) Load() ([]sandbox.Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// checkIdentities validates that every sandbox config has a valid,
// unique ID while still permitting incomplete Setup drafts.
func checkIdentities(configs []sandbox.Config) error {
	seen := make(map[string]bool, len(configs))
	for _, cfg := range configs {
		if !sandbox.ValidID(cfg.ID) {
			return fmt.Errorf("invalid sandbox ID %q", cfg.ID)
		}
		if seen[cfg.ID] {
			return fmt.Errorf("duplicate sandbox ID %q", cfg.ID)
		}
		seen[cfg.ID] = true
	}
	return nil
}

func (s *Store) load() (configs []sandbox.Config, err error) {
	defer func() { s.loaded, s.loadErr = true, err }()
	data, err := os.ReadFile(filepath.Join(s.dir, sandboxesFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &configs); err != nil {
		return nil, err
	}
	if err := checkIdentities(configs); err != nil {
		return nil, err
	}
	return configs, nil
}

// Save replaces the saved configs. The file is written beside its place
// and moved there, so that it is never seen half written.
func (s *Store) Save(configs []sandbox.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.loaded {
		s.load()
	}
	if s.loadErr != nil {
		return s.loadErr
	}
	if err := checkIdentities(configs); err != nil {
		return err
	}
	if configs == nil {
		configs = []sandbox.Config{}
	}
	data, err := json.MarshalIndent(configs, "", "  ")
	if err != nil {
		return err
	}
	if err := Secure(s.dir); err != nil {
		return err
	}
	path := filepath.Join(s.dir, sandboxesFile)
	tmp, err := os.CreateTemp(s.dir, sandboxesFile+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(append(data, '\n')); err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}
