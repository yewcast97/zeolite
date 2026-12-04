//go:build linux

package main

import "golang.org/x/sys/unix"

// disableDumpable clears the dumpable flag on Linux so /proc/1/fd/* is
// root-owned and cannot be opened for writing by same-UID processes in
// the workstation.
func disableDumpable() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
