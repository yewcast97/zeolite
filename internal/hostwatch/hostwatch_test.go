package hostwatch

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"zeolite/internal/sandbox"
)

func TestParseSSID(t *testing.T) {
	summary := `<dictionary> {
  BSSID : aa:bb:cc:dd:ee:ff
  InterfaceType : WiFi
  LinkStatusActive : TRUE
  SSID : Office Network 5G
  Security : WPA2_PSK
}`
	if ssid, ok, redacted := parseSSID(summary); !ok || redacted || ssid != "Office Network 5G" {
		t.Errorf("parsed %q, ok=%v, redacted=%v", ssid, ok, redacted)
	}
	// BSSID is not the SSID.
	if ssid, ok, redacted := parseSSID("  BSSID : aa:bb:cc:dd:ee:ff\n  InterfaceType : Ethernet\n"); ok || redacted || ssid != "" {
		t.Errorf("a summary without an SSID gave %q, ok=%v, redacted=%v", ssid, ok, redacted)
	}
	if ssid, ok, redacted := parseSSID("  SSID : <redacted>\n"); ok || !redacted || ssid != "" {
		t.Errorf("a withheld name gave %q, ok=%v, redacted=%v, want redacted=true", ssid, ok, redacted)
	}
}

func TestMet(t *testing.T) {
	reads := 0
	w := &Watchdog{readSSIDs: func() ([]string, bool) { reads++; return []string{"Office"}, false }}
	office := sandbox.HostCondition{Kind: sandbox.WiFiSSID, Value: "Office"}
	cafe := sandbox.HostCondition{Kind: sandbox.WiFiSSID, Value: "Cafe"}

	if !w.Met(nil) {
		t.Error("no conditions are unmet")
	}
	if !w.Met([]sandbox.HostCondition{office}) {
		t.Error("a condition that holds is unmet")
	}
	// A condition that does not hold is unmet, and so is one of a kind
	// the Watchdog does not know.
	for _, unmet := range [][]sandbox.HostCondition{{cafe}, {office, cafe}, {{Kind: "bogus", Value: "x"}}} {
		if w.Met(unmet) {
			t.Errorf("%v is met", unmet)
		}
	}
	if reads != 1 {
		t.Errorf("the Mac was read %d times within a second", reads)
	}

	// A name that cannot be read is unmet.
	w = &Watchdog{readSSIDs: func() ([]string, bool) { return nil, false }}
	if w.Met([]sandbox.HostCondition{office}) {
		t.Error("an unreadable network name is met")
	}
}

// When macOS 15+ redacts the Wi-Fi SSID, Wi-Fi Host Conditions remain
// unmet and the Watchdog logs clear Location Services guidance once
// rather than failing silently or spamming the log.
func TestMetLogsLocationServicesGuidanceWhenSSIDIsRedacted(t *testing.T) {
	var mu sync.Mutex
	var said []string
	redacted := true
	var ssids []string
	w := &Watchdog{
		readSSIDs: func() ([]string, bool) {
			mu.Lock()
			defer mu.Unlock()
			return ssids, redacted
		},
		say: func(line string) {
			mu.Lock()
			defer mu.Unlock()
			said = append(said, line)
		},
	}
	office := []sandbox.HostCondition{{Kind: sandbox.WiFiSSID, Value: "Office"}}
	if w.Met(office) {
		t.Fatal("a redacted Wi-Fi SSID met a Host Condition")
	}
	if w.Met(office) {
		t.Fatal("a redacted Wi-Fi SSID met a Host Condition on repeat check")
	}
	mu.Lock()
	if len(said) != 1 || !strings.Contains(said[0], "Location Services") || !strings.Contains(said[0], "<redacted>") {
		t.Fatalf("expected one Location Services guidance log, got %q", said)
	}
	mu.Unlock()

	// After Forget, redaction is logged again once, and once Location
	// Services grants the real SSID, the Host Condition holds.
	w.Forget()
	if w.Met(office) {
		t.Fatal("redacted SSID met after Forget")
	}
	mu.Lock()
	if len(said) != 2 {
		t.Fatalf("expected second log after Forget, got %q", said)
	}
	ssids, redacted = []string{"Office"}, false
	mu.Unlock()
	w.Forget()
	if !w.Met(office) {
		t.Fatal("real SSID did not meet Host Condition")
	}
}

// Reading Wi-Fi SSIDs does not hold w.mu, so Forget returns at once
// even while ipconfig is still running, and discards the pre-Forget
// reading when it completes.
func TestForgetDoesNotBlockWhileReadingSSIDs(t *testing.T) {
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var mu sync.Mutex
	calls := 0
	w := &Watchdog{
		readSSIDs: func() ([]string, bool) {
			mu.Lock()
			calls++
			n := calls
			mu.Unlock()
			started <- struct{}{}
			if n == 1 {
				<-release
				return []string{"BeforeSleep"}, false
			}
			return []string{"AfterWake"}, false
		},
	}
	done := make(chan bool, 1)
	go func() {
		done <- w.Met([]sandbox.HostCondition{{Kind: sandbox.WiFiSSID, Value: "BeforeSleep"}})
	}()
	<-started

	forgot := make(chan struct{})
	go func() {
		w.Forget()
		close(forgot)
	}()
	select {
	case <-forgot:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("Forget blocked while readSSIDs was running")
	}
	close(release)
	if <-done {
		t.Error("in-flight Met across Forget returned true with pre-sleep SSID")
	}

	// The pre-Forget reading was discarded, so the next Met reads afresh.
	if !w.Met([]sandbox.HostCondition{{Kind: sandbox.WiFiSSID, Value: "AfterWake"}}) {
		t.Error("Met after Forget did not read afresh")
	}
	if w.Met([]sandbox.HostCondition{{Kind: sandbox.WiFiSSID, Value: "BeforeSleep"}}) {
		t.Error("stale pre-Forget SSID remained cached")
	}
}

// interfacesOf keeps only up non-loopback interfaces with an IPv4
// address that lead out through a router or point-to-point link,
// ordering system-named hardware ports first.
func TestInterfacesFilteringAndOrder(t *testing.T) {
	addr := func(s string) []netip.Addr { return []netip.Addr{netip.MustParseAddr(s)} }
	seen := []seenInterface{
		{Name: "lo0", Index: 1, Up: true, Loopback: true, Addrs: addr("127.0.0.1")},
		{Name: "utun4", Index: 30, Up: true, PointToPoint: true, Addrs: addr("10.8.0.2")},
		{Name: "bridge100", Index: 26, Up: true, Hardware: true, Addrs: addr("192.168.64.1")},
		{Name: "en0", Index: 11, Up: true, Hardware: true, Addrs: addr("192.168.1.20")},
		{Name: "en6", Index: 15, Up: false, Hardware: true, Addrs: addr("10.1.0.7")},
		{Name: "en7", Index: 16, Up: true, Hardware: true},
		{Name: "bad name", Index: 17, Up: true, PointToPoint: true, Addrs: addr("10.2.0.1")},
	}
	routers := map[int]netip.Addr{11: netip.MustParseAddr("192.168.1.1"), 15: netip.MustParseAddr("10.1.0.1")}
	titles := map[string]string{"en0": "Wi-Fi", "bridge100": "Bridge"}
	got := interfacesOf(seen, routers, titles)
	want := []Interface{
		{Name: "en0", Title: "Wi-Fi"},
		{Name: "utun4", Title: ""},
	}
	if len(got) != len(want) {
		t.Fatalf("interfacesOf returned %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("interface %d is %+v, want %+v", i, got[i], want[i])
		}
	}
}

// The interfaces offered are ones a sandbox could leave by now: each has
// a name an Allowed Interface takes and an address, and loopback, which
// leads nowhere, is not among them.
func TestThisMacsInterfaces(t *testing.T) {
	got := Interfaces()
	seen := map[string]bool{}
	for _, ifc := range got {
		if !sandbox.ValidInterfaceName(ifc.Name) || ifc.Name == "lo0" {
			t.Errorf("%q is offered as an Interface", ifc.Name)
		}
		if seen[ifc.Name] {
			t.Errorf("%s is offered twice", ifc.Name)
		}
		seen[ifc.Name] = true
		if ifi, err := net.InterfaceByName(ifc.Name); err != nil {
			t.Errorf("%s is offered but could not be inspected (%v)", ifc.Name, err)
		} else if addrs, addrErr := ipv4AddrsOf(func(i net.Interface) ([]net.Addr, error) { return i.Addrs() }, *ifi); addrErr != nil || len(addrs) == 0 {
			t.Errorf("%s is offered with no IPv4 address (%v)", ifc.Name, addrErr)
		}
	}
	if len(got) == 0 {
		// Fail instead of silently passing with zero results when this Mac
		// actually has an up non-loopback IPv4 interface with a route or P2P link.
		if hasActiveNonLoopbackIPv4(t) {
			t.Fatal("Interfaces() returned no interfaces on a Mac with active IPv4 interfaces")
		}
		t.Skip("this Mac has no active non-loopback IPv4 interface")
	}
}

func hasActiveNonLoopbackIPv4(t *testing.T) bool {
	t.Helper()
	all, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifi := range all {
		addrs, _ := ipv4AddrsOf(func(i net.Interface) ([]net.Addr, error) { return i.Addrs() }, ifi)
		if ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagLoopback == 0 && len(addrs) > 0 && (strings.HasPrefix(ifi.Name, "en") || ifi.Flags&net.FlagPointToPoint != 0) {
			return true
		}
	}
	return false
}

// What the system calls a port is read from its own listing, by the
// interface's name; an interface that is no hardware port has no title.
func TestParsePorts(t *testing.T) {
	const listing = `
Hardware Port: Ethernet Adapter (en3)
Device: en3
Ethernet Address: 02:00:00:00:00:01

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 02:00:00:00:00:02

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 02:00:00:00:00:03

VLAN Configurations
===================
`
	got := parsePorts(listing)
	want := map[string]string{"en3": "Ethernet Adapter (en3)", "en0": "Wi-Fi", "bridge0": "Thunderbolt Bridge"}
	if len(got) != len(want) {
		t.Fatalf("the ports read are %v", got)
	}
	for name, title := range want {
		if got[name] != title {
			t.Errorf("%s is titled %q, want %q", name, got[name], title)
		}
	}
	if len(parsePorts("networksetup: something went wrong\n")) != 0 {
		t.Error("titles were read from what is no listing")
	}
}

// An Addrs() failure on any active (Up) interface causes
// readSeenInterfacesFrom to fail closed instead of silently dropping
// that interface from the physical exit baseline.
func TestReadSeenInterfacesFailsClosedOnAddrError(t *testing.T) {
	ifaces := []net.Interface{
		{Name: "en0", Index: 11, Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 1}},
		{Name: "en5", Index: 14, Flags: net.FlagUp, HardwareAddr: net.HardwareAddr{2, 0, 0, 0, 0, 2}},
	}
	_, err := readSeenInterfacesFrom(
		func() ([]net.Interface, error) { return ifaces, nil },
		func(ifi net.Interface) ([]net.Addr, error) {
			if ifi.Name == "en5" {
				return nil, errors.New("sysctl: interrupted")
			}
			return []net.Addr{&net.IPNet{IP: net.IPv4(192, 168, 1, 20), Mask: net.CIDRMask(24, 32)}}, nil
		},
	)
	if err == nil {
		t.Fatal("readSeenInterfacesFrom swallowed an Addrs() error on an Up interface")
	}
}
