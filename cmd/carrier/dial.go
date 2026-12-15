//go:build darwin

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"zeolite/internal/sandbox"
)

// Why the Carrier makes no socket for a destination. Neither is an
// answer from the far end, and the sandbox is told neither: it hears
// nothing.
var (
	errNoInterface = errors.New("there is no Interface in use")
	errNotCarried  = errors.New("the Carrier carries nothing there")
)

// dialTimeout is how long a connection may take to be made.
const dialTimeout = 10 * time.Second

// connect is the one place where the Carrier makes a socket. The socket
// is bound to the Interface in use, and goes to a public address, or to
// a stand-in address where that Interface answers names with those,
// that is neither this Mac's own, nor on a directly-attached LAN subnet
// of the Interface in use, nor an expected or measured exit address of
// the Interface in use. Interfaces not in use and this Mac's other
// physical exit addresses are not blackholed here, so the Carrier never
// acts as a destination oracle for them. The destination is an address:
// no name is ever resolved.
func (c *carrier) connect(ctx context.Context, network string, dst netip.AddrPort) (net.Conn, error) {
	addr := dst.Addr()
	c.mu.Lock()
	use := c.inUse
	own := c.own[addr]
	blockedExit := c.interfaceExits[use.name][addr] || (c.liveExit.IsValid() && addr == c.liveExit)
	onLink := !(c.standIns[use.name] && sandbox.StandInAddress(addr)) && inSubnets(c.onLink[use.name], addr)
	c.mu.Unlock()
	if use == (chosen{}) {
		return nil, errNoInterface
	}
	if !addr.Is4() || !sandbox.CarriesTo(addr, c.standIns[use.name]) || own || blockedExit || onLink {
		return nil, errNotCarried
	}
	return c.dialBound(ctx, use.index, network, dst.String())
}

// dialBound makes a socket bound to the interface of an index, with
// IP_BOUND_IF: its packets leave by that interface or not at all.
func dialBound(ctx context.Context, index int, network, address string) (net.Conn, error) {
	dialer := net.Dialer{
		Timeout: dialTimeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			var bindErr error
			if err := c.Control(func(fd uintptr) {
				bindErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF, index)
			}); err != nil {
				return err
			}
			return bindErr
		},
	}
	return dialer.DialContext(ctx, network, address)
}
