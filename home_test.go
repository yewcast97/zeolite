package main

import (
	"strings"
	"testing"

	"zeolite/internal/pack"
	"zeolite/internal/sandbox"
)

// Where the VM does not answer, a sandbox's Home is not known to be
// gone: deleting it is an error, and the sandbox is then kept.
func TestAHomeIsNotTakenForDeletedWithoutTheVM(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	catalog, err := pack.NewCatalog()
	if err != nil {
		t.Fatal(err)
	}
	b := newBackend(t.TempDir(), t.TempDir(), t.TempDir(), "testinstance", catalog, func(sandbox.Update) {})
	if err := b.RemoveHome("s0a1b2c3d4e"); err == nil || !strings.Contains(err.Error(), "VM is not available") {
		t.Errorf("deleting a Home with no VM: %v", err)
	}
}
