package sandbox

import "net/netip"

// NonPublicPrefixes are the address ranges a sandbox's egress never
// reaches: loopback, private networks, link-local, carrier-grade NAT,
// documentation ranges, multicast, reserved ranges, and the non-public
// and IPv4-embedding IPv6 ranges (IPv4-compatible, NAT64, Teredo, 6to4,
// documentation, unique local, link-local and multicast). The Mac's own
// services, the LAN, the VM and other containers all live in them.
var NonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 documentation (RFC 5737)
	netip.MustParsePrefix("192.31.196.0/24"), // AS112-v4 (RFC 7535)
	netip.MustParsePrefix("192.52.193.0/24"), // AMT (RFC 7450)
	netip.MustParsePrefix("192.88.99.0/24"),  // deprecated 6to4 anycast (RFC 7526)
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("192.175.48.0/24"), // Direct Delegation AS112 (RFC 7534)
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 documentation (RFC 5737)
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 documentation (RFC 5737)
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),

	netip.MustParsePrefix("::/96"),          // unspecified, loopback and IPv4-compatible
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("100::/64"),       // discard-only (RFC 6666)
	netip.MustParsePrefix("2001::/32"),       // Teredo
	netip.MustParsePrefix("2001:1::1/128"),   // Port Control Protocol anycast (RFC 7723)
	netip.MustParsePrefix("2001:1::2/128"),   // Traversal Using Relays around NAT anycast (RFC 8155)
	netip.MustParsePrefix("2001:1::3/128"),   // DNS-SD Service Registration Protocol anycast (RFC 9665)
	netip.MustParsePrefix("2001:2::/48"),     // benchmarking (RFC 5180)
	netip.MustParsePrefix("2001:3::/32"),     // AMT (RFC 7450)
	netip.MustParsePrefix("2001:4:112::/48"), // AS112-v6 (RFC 7535)
	netip.MustParsePrefix("2001:10::/28"),    // ORCHID (RFC 4843)
	netip.MustParsePrefix("2001:20::/28"),    // ORCHIDv2 (RFC 7343)
	netip.MustParsePrefix("2001:30::/28"),    // DRIP DETs (RFC 9374)
	netip.MustParsePrefix("2001:db8::/32"),   // documentation (RFC 3849)
	netip.MustParsePrefix("2002::/16"),       // 6to4
	netip.MustParsePrefix("2620:4f:8000::/48"), // Direct Delegation AS112-v6 (RFC 7534)
	netip.MustParsePrefix("3fff::/20"),       // documentation (RFC 9637)
	netip.MustParsePrefix("fc00::/7"),        // unique local
	netip.MustParsePrefix("fe80::/10"),       // link-local
	netip.MustParsePrefix("ff00::/8"),        // multicast
}

// globalUnicastIPv6 is the IANA IPv6 Global Unicast allocation (2000::/3).
// Non-global IPv6 space (such as deprecated site-local fec0::/10, SRv6
// 5f00::/16, and unassigned IETF blocks) is never public.
var globalUnicastIPv6 = netip.MustParsePrefix("2000::/3")

// StandInAddresses is the range of the stand-in addresses. What an
// Interface leads to may answer a name with one of them in place of the
// name's own, and take a connection made to it for one to the name. The
// range is kept for measuring networks, so no host of the internet has
// an address in it, and it is among the NonPublicPrefixes: a sandbox
// connects to it only by an Allowed Interface that is said to answer
// names so, and while that is the Interface in use.
var StandInAddresses = netip.MustParsePrefix("198.18.0.0/15")

// StandInAddress reports whether a is a stand-in address.
func StandInAddress(a netip.Addr) bool {
	return a.IsValid() && StandInAddresses.Contains(a.Unmap().WithZone(""))
}

// PublicAddress reports whether a is an address on the public internet.
// An IPv4-mapped IPv6 address is judged as the IPv4 address it holds.
func PublicAddress(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap().WithZone("")
	if a.Is6() && !globalUnicastIPv6.Contains(a) {
		return false
	}
	for _, p := range NonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// CarriesTo reports whether a sandbox's egress or probe may connect to
// a: a public IPv4 address, or a stand-in address when standIns is
// true. An IPv4-mapped IPv6 address is judged as the IPv4 address it
// holds.
func CarriesTo(a netip.Addr, standIns bool) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	return a.Is4() && (PublicAddress(a) || standIns && StandInAddress(a))
}
