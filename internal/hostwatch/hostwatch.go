// Package hostwatch is the Host Watchdog: it evaluates Host Conditions,
// facts about the Mac that a sandbox's egress depends on, it reads this
// Mac's physical exit addresses for the sandboxes that expect those, or any
// exit address but those, and it names this Mac's interfaces for
// whoever configures a sandbox's Allowed Interfaces.
//
// It is the one part of the app's process that opens a connection, and
// only to read this Mac's physical exit addresses: each on a socket bound to
// one of this Mac's physical Interfaces, to a probe URL or to the sandbox's
// resolver.
package hostwatch

import (
	"context"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"zeolite/internal/sandbox"
)

const (
	ipconfigProgram     = "/usr/sbin/ipconfig"
	networksetupProgram = "/usr/sbin/networksetup"
	commandTimeout      = 3 * time.Second
)

// Watchdog evaluates Host Conditions, and reads this Mac's physical
// exit addresses. One is shared by every sandbox: each asks for
// every heartbeat, and the Mac's Wi-Fi networks are read at most
// once in maxAge whoever asks.
type Watchdog struct {
	// readSSIDs returns the names of the Wi-Fi networks the Mac is
	// joined to, and whether macOS redacted any SSID.
	readSSIDs func() ([]string, bool)
	// say writes a line to the app's log.
	say func(string)

	mu             sync.Mutex
	ssids          []string
	redacted       bool
	redactedLogged bool
	readAt         time.Time
	reading        bool
	readDone       chan struct{}
	ssidEpoch      uint64

	// physical reads this Mac's physical exit addresses, under a lock of
	// its own.
	physical *physicalExits
}

// maxAge is how old a reading of the Mac may be. It is well under the
// heartbeat's interval, so a condition that fails is acted on by the
// next heartbeat.
const maxAge = time.Second

// New returns a Watchdog that reads this Mac.
func New() *Watchdog {
	return &Watchdog{
		readSSIDs: joinedSSIDs,
		say:       func(line string) { log.Print(line) },
		physical:  newPhysicalExits(),
	}
}

// Met reports whether every condition holds now. A condition that cannot
// be read counts as unmet: not knowing is no reason to let traffic out.
func (w *Watchdog) Met(conditions []sandbox.HostCondition) bool {
	for _, c := range conditions {
		if !w.met(c) {
			return false
		}
	}
	return true
}

func (w *Watchdog) met(c sandbox.HostCondition) bool {
	switch c.Kind {
	case sandbox.WiFiSSID:
		ssids, redacted := w.currentSSIDs()
		for _, ssid := range ssids {
			if ssid == c.Value {
				return true
			}
		}
		if redacted {
			w.noteSSIDRedacted()
		}
	}
	return false
}

func (w *Watchdog) noteSSIDRedacted() {
	w.mu.Lock()
	if w.redactedLogged {
		w.mu.Unlock()
		return
	}
	w.redactedLogged = true
	say := w.say
	w.mu.Unlock()
	const guidance = "macOS redacted the Wi-Fi network name (<redacted>): on macOS 15+, Location Services permission is required to read Wi-Fi SSIDs; Wi-Fi Host Conditions stay unmet until it is granted"
	if say != nil {
		say(guidance)
	} else {
		log.Print(guidance)
	}
}

func (w *Watchdog) currentSSIDs() (ssids []string, redacted bool) {
	w.mu.Lock()
	if !w.readAt.IsZero() && time.Since(w.readAt) <= maxAge {
		ssids, redacted = w.ssids, w.redacted
		w.mu.Unlock()
		return ssids, redacted
	}
	for w.reading {
		done := w.readDone
		w.mu.Unlock()
		<-done
		w.mu.Lock()
		if !w.readAt.IsZero() && time.Since(w.readAt) <= maxAge {
			ssids, redacted = w.ssids, w.redacted
			w.mu.Unlock()
			return ssids, redacted
		}
	}
	w.reading = true
	done := make(chan struct{})
	w.readDone = done
	epoch := w.ssidEpoch
	read := w.readSSIDs
	w.mu.Unlock()

	got, gotRedacted := read()

	w.mu.Lock()
	if epoch == w.ssidEpoch {
		w.ssids, w.redacted, w.readAt = got, gotRedacted, time.Now()
		if !gotRedacted {
			w.redactedLogged = false
		}
	} else {
		// Forget ran while readSSIDs was in flight: fail closed instead
		// of handing pre-sleep SSIDs back to the caller.
		got, gotRedacted = nil, false
	}
	w.reading = false
	close(done)
	w.mu.Unlock()
	return got, gotRedacted
}

var ssidLine = regexp.MustCompile(`(?m)^\s*SSID : (.+)$`)

// joinedSSIDs asks `/usr/sbin/ipconfig getsummary`, which reports the
// network name on recent macOS, where `networksetup` does not.
func joinedSSIDs() (ssids []string, redacted bool) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, false
	}
	for _, iface := range interfaces {
		if !strings.HasPrefix(iface.Name, "en") || iface.Flags&net.FlagUp == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
		out, err := exec.CommandContext(ctx, ipconfigProgram, "getsummary", iface.Name).Output()
		cancel()
		if err != nil {
			continue
		}
		ssid, ok, isRedacted := parseSSID(string(out))
		if isRedacted {
			redacted = true
			continue
		}
		if ok {
			ssids = append(ssids, ssid)
		}
	}
	return ssids, redacted
}

// parseSSID reads the network name from `ipconfig getsummary`. A name
// macOS withholds, which it prints as "<redacted>", is reported via
// redacted so callers can explain the macOS 15+ Location Services
// requirement instead of locking silently.
func parseSSID(summary string) (ssid string, ok bool, redacted bool) {
	m := ssidLine.FindStringSubmatch(summary)
	if m == nil {
		return "", false, false
	}
	if strings.TrimSpace(m[1]) == "<redacted>" {
		return "", false, true
	}
	return m[1], true, false
}

// Interface is one of this Mac's network interfaces that a sandbox
// could leave by now.
type Interface struct {
	// Name is the interface's name, which is what an Allowed Interface
	// holds: en0.
	Name string
	// Title is what the system calls the interface's port, as the menu
	// bar and System Settings do: Wi-Fi. A tunnel has none.
	Title string
}

// Interfaces lists the interfaces of this Mac that a sandbox could leave
// by at this moment: those that are up with an IPv4 address and lead
// somewhere, through a router or, as a tunnel does, to one other end.
// Loopback and a host-only bridge lead nowhere and are left out. It
// answers at once: the system's titles are read beside it, and are
// there from the second time it is asked.
func Interfaces() []Interface {
	seen, err := readSeenInterfaces()
	if err != nil {
		return nil
	}
	routers, _ := defaultRouters()
	return interfacesOf(seen, routers, ports.titles())
}

// interfacesOf picks the interfaces a sandbox could leave by and orders
// hardware ports named by the system first.
func interfacesOf(seen []seenInterface, routers map[int]netip.Addr, titles map[string]string) []Interface {
	var list []Interface
	for _, s := range seen {
		_, routed := routers[s.Index]
		if !sandbox.ValidInterfaceName(s.Name) || !s.Up || s.Loopback || len(s.Addrs) == 0 {
			continue
		}
		if !routed && !s.PointToPoint {
			continue
		}
		list = append(list, Interface{Name: s.Name, Title: titles[s.Name]})
	}
	// The ports the system names come first, as it orders its own list.
	sort.SliceStable(list, func(i, j int) bool { return list[i].Title != "" && list[j].Title == "" })
	return list
}

// ipv4AddrsOf returns an interface's IPv4 addresses in the order the
// system lists them, propagating any error reading them.
func ipv4AddrsOf(addrsOf func(net.Interface) ([]net.Addr, error), ifi net.Interface) ([]netip.Addr, error) {
	addrs, err := addrsOf(ifi)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, addr := range addrs {
		if ipn, ok := addr.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(ipn.IP.To4()); ok {
				out = append(out, ip)
			}
		}
	}
	return out, nil
}

// readSeenInterfaces reads this Mac's interfaces and their IPv4
// addresses once for both Interfaces and physical-interface discovery.
func readSeenInterfaces() ([]seenInterface, error) {
	return readSeenInterfacesFrom(net.Interfaces, func(ifi net.Interface) ([]net.Addr, error) {
		return ifi.Addrs()
	})
}

func readSeenInterfacesFrom(list func() ([]net.Interface, error), addrsOf func(net.Interface) ([]net.Addr, error)) ([]seenInterface, error) {
	all, err := list()
	if err != nil {
		return nil, err
	}
	seen := make([]seenInterface, 0, len(all))
	for _, ifi := range all {
		up := ifi.Flags&net.FlagUp != 0
		addrs, err := ipv4AddrsOf(addrsOf, ifi)
		if err != nil && up {
			return nil, err
		}
		seen = append(seen, seenInterface{
			Name:         ifi.Name,
			Index:        ifi.Index,
			Up:           up,
			Loopback:     ifi.Flags&net.FlagLoopback != 0,
			PointToPoint: ifi.Flags&net.FlagPointToPoint != 0,
			Hardware:     len(ifi.HardwareAddr) > 0,
			Addrs:        addrs,
		})
	}
	return seen, nil
}

// portsMaxAge is how old the system's titles may be: a port is added or
// renamed when hardware is plugged in or a setting is changed, by hand.
const portsMaxAge = 10 * time.Second

// portTitles holds what the system calls each interface's port. Reading
// it runs a program, so it is read beside whoever asks, at most once in
// portsMaxAge.
type portTitles struct {
	mu      sync.Mutex
	known   map[string]string
	read    time.Time
	reading bool
}

var ports portTitles

// titles returns the titles last read, and reads them again beside the
// caller when they are older than portsMaxAge.
func (p *portTitles) titles() map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.reading && time.Since(p.read) > portsMaxAge {
		p.reading = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
			out, err := exec.CommandContext(ctx, networksetupProgram, "-listallhardwareports").Output()
			cancel()
			p.mu.Lock()
			defer p.mu.Unlock()
			if err == nil {
				p.known = parsePorts(string(out))
			}
			p.read, p.reading = time.Now(), false
		}()
	}
	return p.known
}

var portLine = regexp.MustCompile(`(?m)^Hardware Port: (.+)\nDevice: (\S+)$`)

// parsePorts reads `networksetup -listallhardwareports`: for each
// interface that is a hardware port, what the system calls the port.
func parsePorts(listing string) map[string]string {
	titles := map[string]string{}
	for _, m := range portLine.FindAllStringSubmatch(listing, -1) {
		titles[m[2]] = strings.TrimSpace(m[1])
	}
	return titles
}
