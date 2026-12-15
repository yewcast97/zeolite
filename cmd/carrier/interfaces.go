//go:build darwin

package main

import (
	"net"
	"net/netip"
	"strings"
)

// seenInterface is one of this Mac's interfaces as the Carrier looks at
// it: the facts by which the Interface in use is chosen.
type seenInterface struct {
	Name  string
	Index int
	// Up is whether the interface is up.
	Up bool
	// AddrErr is true when reading this interface's addresses failed.
	AddrErr bool
	// Addrs are its IPv4 addresses.
	Addrs []netip.Addr
	// Subnets are its directly-attached broadcast/LAN IPv4 prefixes.
	Subnets []netip.Prefix
}

// lookAtInterfaces reads this Mac's interfaces.
func lookAtInterfaces() []seenInterface {
	all, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make([]seenInterface, 0, len(all))
	for _, ifi := range all {
		s := seenInterface{Name: ifi.Name, Index: ifi.Index, Up: ifi.Flags&net.FlagUp != 0}
		addrs, err := ifi.Addrs()
		if err != nil {
			s.AddrErr = true
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				if addr, ok := netip.AddrFromSlice(ipn.IP.To4()); ok {
					s.Addrs = append(s.Addrs, addr)
					if ifi.Flags&(net.FlagLoopback|net.FlagPointToPoint) == 0 {
						if ones, bits := ipn.Mask.Size(); bits == 32 && ones > 0 && ones < 32 {
							s.Subnets = append(s.Subnets, netip.PrefixFrom(addr, ones).Masked())
						}
					}
				}
			}
		}
		seen = append(seen, s)
	}
	return seen
}

func joinAddrs(addrs []netip.Addr) string {
	if len(addrs) == 0 {
		return ""
	}
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return strings.Join(parts, " ")
}

// chosen is an interface by its name, its index, and its current IPv4
// addresses: an interface recreated under its name or assigned different
// addresses is another.
type chosen struct {
	name  string
	index int
	addrs string
}

// choose returns the Interface in use among the Allowed Interfaces: the
// first that is there, is up and has an IPv4 address. It reads facts
// alone. If a preferred Up Interface's addresses could not be read,
// choose fails closed instead of falling through to a less preferred
// Interface. Whether anything was ever carried by an interface, or a
// dial on it succeeded, changes nothing: a sandbox cannot steer itself
// onto a less preferred one.
func choose(allowed []string, seen []seenInterface) chosen {
	for _, name := range allowed {
		for _, s := range seen {
			if s.Name != name {
				continue
			}
			if s.Up && s.AddrErr {
				return chosen{}
			}
			if s.Up && len(s.Addrs) > 0 {
				return chosen{name: s.Name, index: s.Index, addrs: joinAddrs(s.Addrs)}
			}
		}
	}
	return chosen{}
}

// ownAddresses are the addresses this Mac has, on any interface.
func ownAddresses(seen []seenInterface) map[netip.Addr]bool {
	own := map[netip.Addr]bool{}
	for _, s := range seen {
		for _, a := range s.Addrs {
			own[a] = true
		}
	}
	return own
}

// onLinkSubnets are the directly-attached IPv4 LAN subnets of this Mac's
// up non-loopback, non-point-to-point interfaces, scoped by interface name
// so an Interface not in use never creates a destination oracle.
func onLinkSubnets(seen []seenInterface) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	for _, s := range seen {
		if !s.Up || len(s.Subnets) == 0 {
			continue
		}
		out[s.Name] = append(out[s.Name], s.Subnets...)
	}
	return out
}

func inSubnets(subnets []netip.Prefix, addr netip.Addr) bool {
	for _, p := range subnets {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
