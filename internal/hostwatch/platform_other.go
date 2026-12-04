//go:build !darwin

package hostwatch

import (
	"errors"
	"net/netip"
	"syscall"

	"zeolite/internal/probe"
)

var errUnsupported = errors.New("hostwatch is supported only on macOS")

func boundControl(int) probe.Control {
	return func(_, _ string, _ syscall.RawConn) error {
		return errUnsupported
	}
}

func defaultRouters() (map[int]netip.Addr, error) {
	return nil, errUnsupported
}
