//go:build darwin

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"zeolite/internal/sandbox"
)

// The tests need neither the internet nor root. The sandbox's side of
// the Packet stream is a second network stack, in the test, that has the
// sandbox's address; this Mac's interfaces, the bound dial and the time
// are the test's to say.

// Addresses of the tests: public ones that stand for the internet, and
// what this Mac's interfaces have.
var (
	farEnd   = netip.MustParseAddrPort("198.51.101.20:443")
	resolver = netip.MustParseAddr("1.1.1.1")
	exit     = netip.MustParseAddr("203.0.114.9")
)

// dialed is one socket the Carrier asked for.
type dialed struct {
	index   int
	network string
	address string
}

// rig is a Carrier with a sandbox on its Packet stream.
type rig struct {
	t *testing.T
	c *carrier
	// sandbox is the sandbox's network stack, and toCarrier the Packet
	// stream as the sandbox writes it.
	sandbox   *stack.Stack
	toCarrier io.Writer

	mu         sync.Mutex
	interfaces []seenInterface
	dials      []dialed
	// answer says how the far end takes a connection to an address: it
	// returns the connection, or why there is none.
	answer  func(ctx context.Context, d dialed) (net.Conn, error)
	reports []sandbox.CarrierReport
	now     time.Time
	// probes counts the connections made as a probe's.
	probes int
	// served are the far ends' sides of the connections serve answered:
	// a server keeps its side until the test is over, whether or not the
	// test looks at it.
	served []net.Conn
}

// tunnel and ethernet are two interfaces this Mac may have.
func tunnel(index int) seenInterface {
	return seenInterface{Name: "utun9", Index: index, Up: true, Addrs: []netip.Addr{netip.MustParseAddr("198.18.0.1")}}
}

func ethernet() seenInterface {
	return seenInterface{Name: "en0", Index: 5, Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.0.7"), netip.MustParseAddr("198.51.101.7")}}
}

// newRig starts a Carrier whose sandbox may leave by utun9, then en0.
func newRig(t *testing.T, interfaces ...seenInterface) *rig {
	t.Helper()
	return newRigOf(t, sandbox.CarrierConfig{
		AllowedInterfaces: []string{"utun9", "en0"},
		Resolver:          resolver.String(),
		InterfaceExits: map[string][]string{
			"utun9": {exit.String()},
			"en0":   {exit.String()},
		},
	}, interfaces...)
}

// newRigOf starts a Carrier with a config.
func newRigOf(t *testing.T, cfg sandbox.CarrierConfig, interfaces ...seenInterface) *rig {
	t.Helper()
	c, err := newCarrier(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, c: c, interfaces: interfaces, now: time.Unix(1_000_000, 0)}
	c.look = func() []seenInterface {
		r.mu.Lock()
		defer r.mu.Unlock()
		return append([]seenInterface(nil), r.interfaces...)
	}
	c.dialBound = func(ctx context.Context, index int, network, address string) (net.Conn, error) {
		d := dialed{index, network, address}
		r.mu.Lock()
		r.dials = append(r.dials, d)
		answer := r.answer
		r.mu.Unlock()
		if answer == nil {
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		}
		return answer(ctx, d)
	}
	c.now = func() time.Time {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.now
	}
	c.report = func(report sandbox.CarrierReport) {
		r.mu.Lock()
		r.reports = append(r.reports, report)
		r.mu.Unlock()
	}

	// The sandbox: one address, and everything routed to its device.
	r.sandbox = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	device := channel.New(1024, sandbox.PacketMTU, "")
	if err := r.sandbox.CreateNIC(1, device); err != nil {
		t.Fatal(err)
	}
	address := tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4(sandbox.SandboxAddress.As4()).WithPrefix()}
	if err := r.sandbox.AddProtocolAddress(1, address, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	r.sandbox.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	// A port the sandbox picks for itself is never one of the Probe Source
	// Ports: the workstation's ruleset rejects those for anything without
	// the probe's mark, so the Carrier sees one only from the probe.
	first, _ := r.sandbox.PortRange()
	if err := r.sandbox.SetPortRange(first, sandbox.ProbeSourcePortFirst-1); err != nil {
		t.Fatal(err)
	}

	fromSandbox, toCarrier := io.Pipe()
	fromCarrier, toSandbox := io.Pipe()
	r.toCarrier = toCarrier
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.carry(ctx, fromSandbox, toSandbox)
	}()
	// The sandbox's device to the Packet stream, and back.
	go func() {
		for {
			pkt := device.ReadContext(ctx)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			frame, _ := sandbox.AppendPacket(nil, view.AsSlice())
			view.Release()
			if _, err := toCarrier.Write(frame); err != nil {
				return
			}
		}
	}()
	go func() {
		reader := bufio.NewReader(fromCarrier)
		packet := make([]byte, sandbox.MaxPacket)
		for {
			n, err := sandbox.ReadPacket(reader, packet)
			if err != nil {
				return
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet[:n])})
			device.InjectInbound(header.IPv4ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}()
	t.Cleanup(func() {
		cancel()
		toCarrier.Close()
		fromCarrier.Close()
		<-done
		r.sandbox.Close()
	})
	return r
}

// look has the Carrier look at this Mac's interfaces, a moment later.
func (r *rig) look() {
	r.pass(lookEvery)
	r.c.lookOnce()
}

// pass moves the Carrier's clock on.
func (r *rig) pass(d time.Duration) {
	r.mu.Lock()
	r.now = r.now.Add(d)
	r.mu.Unlock()
}

// set changes what interfaces this Mac has, and has the Carrier look.
func (r *rig) set(interfaces ...seenInterface) {
	r.mu.Lock()
	r.interfaces = interfaces
	r.mu.Unlock()
	r.look()
}

// lastReport is what the Carrier last said of the Interface in use.
func (r *rig) lastReport() sandbox.CarrierReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.reports) == 0 {
		return sandbox.CarrierReport{}
	}
	return r.reports[len(r.reports)-1]
}

// acknowledge judges the gate as the gatekeeper would once it has taken
// note of what the Carrier last reported: locked, or open by a lease
// that has its whole duration to run.
func (r *rig) acknowledge(open bool) {
	report := r.lastReport()
	j := sandbox.CarrierJudgement{Open: open, Interface: report.Interface, InterfaceChange: report.InterfaceChange}
	if open {
		j.LeaseFor = sandbox.LeaseDuration
	}
	r.c.judge(j)
}

// hold judges the gate locked with a Hold that lasts.
func (r *rig) hold() {
	report := r.lastReport()
	r.c.judge(sandbox.CarrierJudgement{Held: true, Interface: report.Interface, InterfaceChange: report.InterfaceChange})
}

// dialsTo are the sockets the Carrier asked for, to one address.
func (r *rig) dialsTo(address string) []dialed {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []dialed
	for _, d := range r.dials {
		if d.address == address {
			out = append(out, d)
		}
	}
	return out
}

func (r *rig) dialCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.dials)
}

// serve has the far end answer every connection with a server of the
// test's, and returns that server's side of each.
func (r *rig) serve() <-chan net.Conn {
	accepted := make(chan net.Conn, 64)
	r.mu.Lock()
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		near, far, err := socketPair()
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		r.served = append(r.served, far)
		r.mu.Unlock()
		accepted <- far
		return near, nil
	}
	r.mu.Unlock()
	r.t.Cleanup(func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, far := range r.served {
			far.Close()
		}
	})
	return accepted
}

// socketPair is a connection and its far end, as a socket of this Mac's
// is: one whose side can end what it sends and go on reading, which a
// net.Pipe cannot. The far end then reads that end, as a server reads a
// FIN.
func socketPair() (near, far net.Conn, err error) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return nil, nil, err
	}
	ends := make([]net.Conn, 2)
	for i, fd := range fds {
		file := os.NewFile(uintptr(fd), "socketpair")
		ends[i], err = net.FileConn(file)
		file.Close()
		if err != nil {
			return nil, nil, err
		}
	}
	return ends[0], ends[1], nil
}

// connect makes a connection from the sandbox, waiting at most so long.
func (r *rig) connect(dst netip.AddrPort, wait time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return gonet.DialContextTCP(ctx, r.sandbox, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dst.Addr().As4()), Port: dst.Port()}, ipv4.ProtocolNumber)
}

// probe makes a connection as the gatekeeper's probe does: from the
// sandbox's namespace, and from the next of the Probe Source Ports.
func (r *rig) probe(dst netip.AddrPort, wait time.Duration) (net.Conn, error) {
	r.mu.Lock()
	port := uint16(sandbox.ProbeSourcePortFirst + r.probes)
	r.probes++
	r.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	from := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(sandbox.SandboxAddress.As4()), Port: port}
	return gonet.DialTCPWithBind(ctx, r.sandbox, from, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dst.Addr().As4()), Port: dst.Port()}, ipv4.ProtocolNumber)
}

// silence is how long the tests wait to say that the sandbox heard
// nothing.
const silence = 400 * time.Millisecond

// heardNothing reports whether an attempt to connect neither succeeded
// nor was refused: the sandbox's packets went unanswered.
func heardNothing(err error) bool {
	return err != nil && !errors.Is(err, syscall.ECONNREFUSED) && !strings.Contains(err.Error(), "refused")
}

// ready is a rig whose Interface in use is utun9, acknowledged, with
// the gate open.
func ready(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, tunnel(20), ethernet())
	r.look()
	if got := r.lastReport(); got != (sandbox.CarrierReport{Interface: "utun9", InterfaceChange: 1}) {
		t.Fatalf("the Carrier first reports %+v", got)
	}
	r.acknowledge(true)
	return r
}

// packet builds an IPv4 packet with a transport header's first bytes.
func packet(protocol byte, src, dst netip.Addr, dstPort uint16, change func([]byte)) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	p[8], p[9] = 64, protocol
	copy(p[12:16], src.AsSlice())
	copy(p[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(p[20:22], 40000)
	binary.BigEndian.PutUint16(p[22:24], dstPort)
	if change != nil {
		change(p)
	}
	return p
}

// Only IPv4 TCP, and name queries to the sandbox's resolver, from the
// sandbox's own address, are given to the Carrier's stack to read.
func TestOnlyWhatTheCarrierReadsReachesItsStack(t *testing.T) {
	own := sandbox.SandboxAddress
	web := farEnd.Addr()
	for what, c := range map[string]struct {
		packet []byte
		want   bool
	}{
		"TCP from the sandbox":                   {packet(6, own, web, 443, nil), true},
		"TCP to a private address":               {packet(6, own, netip.MustParseAddr("10.0.0.1"), 22, nil), true}, // read, and then not carried
		"a name query to the resolver":           {packet(17, own, resolver, 53, nil), true},
		"UDP to the resolver on another port":    {packet(17, own, resolver, 443, nil), false},
		"a name query to another resolver":       {packet(17, own, netip.MustParseAddr("8.8.8.8"), 53, nil), false},
		"QUIC":                                   {packet(17, own, web, 443, nil), false},
		"a ping":                                 {packet(1, own, web, 0, nil), false},
		"another protocol":                       {packet(47, own, web, 0, nil), false},
		"TCP that claims another source":         {packet(6, netip.MustParseAddr("192.0.0.3"), web, 443, nil), false},
		"TCP that claims this Mac's address":     {packet(6, netip.MustParseAddr("192.168.0.7"), web, 443, nil), false},
		"a fragment with more to come":           {packet(6, own, web, 443, func(p []byte) { p[6] = 0x20 }), false},
		"a fragment that is not the first":       {packet(6, own, web, 443, func(p []byte) { p[7] = 0x08 }), false},
		"IPv6":                                   {packet(6, own, web, 443, func(p []byte) { p[0] = 0x60 }), false},
		"a header shorter than a header":         {packet(6, own, web, 443, func(p []byte) { p[0] = 0x44 }), false},
		"a header longer than the packet":        {packet(6, own, web, 443, func(p []byte) { p[0] = 0x4f }), false},
		"a length longer than the packet":        {packet(6, own, web, 443, func(p []byte) { binary.BigEndian.PutUint16(p[2:4], 1500) }), false},
		"a length shorter than the header":       {packet(6, own, web, 443, func(p []byte) { binary.BigEndian.PutUint16(p[2:4], 12) }), false},
		"a name query cut before its ports":      {packet(17, own, resolver, 53, nil)[:22], false},
		"a name query whose length hides a port": {packet(17, own, resolver, 53, func(p []byte) { binary.BigEndian.PutUint16(p[2:4], 22) }), false},
		"nothing":                                {nil, false},
		"a few bytes":                            {[]byte{0x45, 0, 0}, false},
	} {
		if got := carried(c.packet, resolver); got != c.want {
			t.Errorf("%s: read %v, want %v", what, got, c.want)
		}
	}

	// And what is not read never becomes a socket, whatever is sent.
	r := ready(t)
	r.serve()
	before := r.c.droppedPackets.Load()
	for _, p := range [][]byte{
		packet(1, own, web, 0, nil),
		packet(17, own, web, 443, nil),
		packet(17, own, netip.MustParseAddr("8.8.8.8"), 53, nil),
		packet(6, netip.MustParseAddr("192.168.0.7"), web, 443, nil),
	} {
		frame, _ := sandbox.AppendPacket(nil, p)
		r.toCarrier.Write(frame)
	}
	deadline := time.Now().Add(5 * time.Second)
	for r.c.droppedPackets.Load() < before+4 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := r.c.droppedPackets.Load() - before; got != 4 {
		t.Errorf("of four packets that are not the Carrier's to read, %d were dropped unread", got)
	}
	if n := r.dialCount(); n != 0 {
		t.Errorf("packets that are not the Carrier's to read made %d sockets", n)
	}
}

func TestAConnectionIsCarriedOnTheInterfaceInUse(t *testing.T) {
	r := newRig(t, tunnel(20), ethernet())
	accepted := r.serve()
	r.look()
	if got := r.lastReport(); got != (sandbox.CarrierReport{Interface: "utun9", InterfaceChange: 1}) {
		t.Fatalf("the Carrier first reports %+v, want the most preferred Interface that is there", got)
	}
	// Until the gatekeeper has taken note of the Interface, nothing is
	// carried, and the sandbox hears nothing.
	if _, err := r.connect(farEnd, silence); !heardNothing(err) || r.dialCount() != 0 {
		t.Fatalf("before the gatekeeper acknowledged the Interface, a connection gave %v and %d sockets", err, r.dialCount())
	}
	r.acknowledge(true)

	conn, err := r.connect(farEnd, 5*time.Second)
	if err != nil {
		t.Fatalf("a connection through the Carrier: %v", err)
	}
	defer conn.Close()
	// The socket is bound to the Interface in use, by its index, and goes
	// to the address the sandbox named: no name, no other port.
	if got := r.dialsTo(farEnd.String()); len(got) == 0 || got[len(got)-1] != (dialed{20, "tcp4", farEnd.String()}) {
		t.Fatalf("the Carrier's sockets to the far end are %+v", got)
	}
	far := <-accepted
	defer far.Close()
	go far.Write([]byte("from the far end"))
	buf := make([]byte, 64)
	if n, err := io.ReadFull(conn, buf[:16]); err != nil || string(buf[:n]) != "from the far end" {
		t.Errorf("the sandbox read %q (%v)", buf[:n], err)
	}
	go conn.Write([]byte("from the sandbox"))
	if n, err := io.ReadFull(far, buf[:16]); err != nil || string(buf[:n]) != "from the sandbox" {
		t.Errorf("the far end read %q (%v)", buf[:n], err)
	}
	// The far end's end is the sandbox's.
	far.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Read(buf); err != io.EOF {
		t.Errorf("after the far end closed, the sandbox read %v", err)
	}
}

// The Carrier dials public addresses only: not a private one, not this
// Mac's own, not the sandbox's own way out. What it does not carry is
// silence, not a refusal.
func TestItCarriesOnlyToPublicAddresses(t *testing.T) {
	r := ready(t)
	r.serve()
	for what, dst := range map[string]string{
		"a private address":                  "10.0.0.5:22",
		"another private address":            "192.168.0.1:80",
		"this Mac's loopback":                "127.0.0.1:8080",
		"the link-local metadata address":    "169.254.169.254:80",
		"carrier-grade NAT":                  "100.64.0.1:80",
		"a stand-in address":                 "198.18.0.2:443",
		"documentation range (RFC 5737)":     "203.0.113.7:443",
		"this Mac's own address on its LAN":  "192.168.0.7:5000",
		"this Mac's own public address":      "198.51.101.7:5000",
		"the sandbox's expected exit":        exit.String() + ":443",
		"the sandbox's own address":          sandbox.SandboxAddress.String() + ":80",
		"multicast":                          "224.0.0.1:80",
		"the address of every host on a LAN": "255.255.255.255:80",
	} {
		_, err := r.connect(netip.MustParseAddrPort(dst), silence)
		if !heardNothing(err) {
			t.Errorf("%s (%s): the sandbox heard %v, want nothing", what, dst, err)
		}
		if got := r.dialsTo(dst); len(got) != 0 {
			t.Errorf("%s (%s): the Carrier made %d sockets", what, dst, len(got))
		}
	}
	// A public address beside them is carried.
	if conn, err := r.connect(farEnd, 5*time.Second); err != nil {
		t.Errorf("a public address: %v", err)
	} else {
		conn.Close()
	}
}

// Where an Allowed Interface answers names with stand-in addresses, the
// Carrier carries to those while it is the Interface in use: the
// sandbox's connections and the probe's alike. It carries to nothing
// else that is not public there, nor to the address this Mac itself has
// in that range, and to no stand-in address by another Interface.
func TestItCarriesToStandInAddressesOnlyWhereNamesAreAnsweredWithThem(t *testing.T) {
	r := newRigOf(t, sandbox.CarrierConfig{
		AllowedInterfaces: []string{"utun9", "en0"},
		Resolver:          resolver.String(),
		InterfaceExits:    map[string][]string{"utun9": {exit.String()}},
		StandInInterfaces: []string{"utun9"},
	}, tunnel(20), ethernet())
	r.look()
	r.acknowledge(true)
	r.serve()

	for _, dst := range []string{"198.18.0.13:443", "198.19.255.254:22"} {
		conn, err := r.connect(netip.MustParseAddrPort(dst), 5*time.Second)
		if err != nil {
			t.Fatalf("a stand-in address (%s) by the Interface that answers with them: %v", dst, err)
		}
		conn.Close()
		if got := r.dialsTo(dst); len(got) != 1 || got[0] != (dialed{20, "tcp4", dst}) {
			t.Errorf("a stand-in address (%s): the Carrier made the sockets %+v, want one bound to utun9", dst, got)
		}
	}
	if conn, err := r.probe(netip.MustParseAddrPort("198.18.0.14:443"), 5*time.Second); err != nil {
		t.Errorf("a probe's connection to a stand-in address: %v", err)
	} else {
		conn.Close()
	}
	for what, dst := range map[string]string{
		"this Mac's own address in the range": "198.18.0.1:9090",
		"a private address":                   "10.0.0.5:22",
		"another private address":             "192.168.0.1:80",
		"this Mac's loopback":                 "127.0.0.1:8080",
		"the link-local metadata address":     "169.254.169.254:80",
		"carrier-grade NAT":                   "100.64.0.1:80",
	} {
		if _, err := r.connect(netip.MustParseAddrPort(dst), silence); !heardNothing(err) {
			t.Errorf("%s (%s): the sandbox heard %v, want nothing", what, dst, err)
		}
		if got := r.dialsTo(dst); len(got) != 0 {
			t.Errorf("%s (%s): the Carrier made %d sockets", what, dst, len(got))
		}
	}

	// By the next Interface, which answers with none, they mean nothing.
	r.set(ethernet())
	r.acknowledge(true)
	const later = "198.18.0.15:443"
	if _, err := r.connect(netip.MustParseAddrPort(later), silence); !heardNothing(err) {
		t.Errorf("a stand-in address by an Interface that answers with none: the sandbox heard %v, want nothing", err)
	}
	if got := r.dialsTo(later); len(got) != 0 {
		t.Errorf("a stand-in address by an Interface that answers with none: the Carrier made %d sockets", len(got))
	}
	if conn, err := r.connect(farEnd, 5*time.Second); err != nil {
		t.Errorf("a public address by that Interface: %v", err)
	} else {
		conn.Close()
	}
}

// The sandbox hears a reset only when the far end refused. What fails
// on this Mac, and a far end that does not answer, are silence.
func TestAResetOnlyWhenTheFarEndRefused(t *testing.T) {
	r := ready(t)
	refuse := func(errno syscall.Errno) {
		r.mu.Lock()
		r.answer = func(context.Context, dialed) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp4", Err: os.NewSyscallError("connect", errno)}
		}
		r.mu.Unlock()
	}
	refuse(syscall.ECONNREFUSED)
	began := time.Now()
	if _, err := r.connect(farEnd, 5*time.Second); err == nil || heardNothing(err) {
		t.Errorf("a far end that refused: the sandbox heard %v, want a refusal", err)
	} else if took := time.Since(began); took > 2*time.Second {
		t.Errorf("a refusal took %s to reach the sandbox", took)
	}
	for what, errno := range map[string]syscall.Errno{
		"no route on this Mac":          syscall.ENETUNREACH,
		"no such host on this Mac":      syscall.EHOSTUNREACH,
		"an interface that is gone":     syscall.ENXIO,
		"a far end that did not answer": syscall.ETIMEDOUT,
		"the Carrier Wall":              syscall.EPERM,
	} {
		refuse(errno)
		if _, err := r.connect(farEnd, silence); !heardNothing(err) {
			t.Errorf("%s: the sandbox heard %v, want nothing", what, err)
		}
	}
	// And none of them moved the sandbox to another Interface.
	for _, d := range r.dialsTo(farEnd.String()) {
		if d.index != 20 {
			t.Errorf("after a dial failed, a socket was bound to interface %d", d.index)
		}
	}
	if len(r.reports) != 1 {
		t.Errorf("dials that failed changed the Interface in use: %+v", r.reports)
	}
}

// timedOut reports whether a read ended because its time was up: the
// connection is still there.
func timedOut(err error) bool {
	var timeout net.Error
	return errors.As(err, &timeout) && timeout.Timeout()
}

// expectReset waits for a connection of the sandbox's to be reset.
func expectReset(t *testing.T, conn net.Conn, why string) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := conn.Read(make([]byte, 16))
	if err == nil || err == io.EOF || timedOut(err) {
		t.Errorf("%s: the sandbox's connection read %v, want a reset", why, err)
	}
}

// Which Interface is in use is read from facts alone, and a change of it
// waits for the gatekeeper: nothing crosses the new Interface under the
// lease that was kept for the old one.
func TestAChangeOfInterface(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	conn, err := r.connect(farEnd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	far := <-accepted

	// The tunnel goes: every flow is reset, the change is reported, and
	// nothing is carried by the next Interface yet.
	r.set(ethernet())
	if got := r.lastReport(); got != (sandbox.CarrierReport{Interface: "en0", InterfaceChange: 2}) {
		t.Fatalf("after the tunnel went the Carrier reports %+v", got)
	}
	expectReset(t, conn, "the Interface in use went")
	far.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := far.Read(make([]byte, 1)); err == nil {
		t.Error("the far end's side of a flow outlived the Interface it left by")
	}
	dials := r.dialCount()
	if _, err := r.connect(farEnd, silence); !heardNothing(err) || r.dialCount() != dials {
		t.Fatalf("before the gatekeeper acknowledged the change, a connection gave %v and %d sockets", err, r.dialCount()-dials)
	}
	// A judgement of the Interface before, however open, takes nothing
	// into use.
	r.c.judge(sandbox.CarrierJudgement{Open: true, Interface: "utun9", InterfaceChange: 1})
	if _, err := r.connect(farEnd, silence); !heardNothing(err) || r.dialCount() != dials {
		t.Fatalf("a judgement of the Interface before let a connection through: %v", err)
	}
	// The gatekeeper names the change: the Interface is in use.
	r.acknowledge(true)
	second, err := r.connect(farEnd, 5*time.Second)
	if err != nil {
		t.Fatalf("after the change was acknowledged: %v", err)
	}
	if got := r.dialsTo(farEnd.String()); got[len(got)-1].index != 5 {
		t.Errorf("after the change the socket was bound to interface %d, want en0's", got[len(got)-1].index)
	}
	<-accepted

	// The preferred Interface returns: the switch back is at once, with
	// the same reset.
	r.set(ethernet(), tunnel(21))
	if got := r.lastReport(); got != (sandbox.CarrierReport{Interface: "utun9", InterfaceChange: 3}) {
		t.Fatalf("after the tunnel returned the Carrier reports %+v", got)
	}
	expectReset(t, second, "a more preferred Interface returned")
	r.acknowledge(true)
	third, err := r.connect(farEnd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := r.dialsTo(farEnd.String()); got[len(got)-1].index != 21 {
		t.Errorf("after the tunnel returned the socket was bound to interface %d, want its new index", got[len(got)-1].index)
	}
	<-accepted

	// The tunnel is made again under its name: it is another interface.
	r.set(ethernet(), tunnel(22))
	if got := r.lastReport(); got != (sandbox.CarrierReport{Interface: "utun9", InterfaceChange: 4}) {
		t.Fatalf("after the tunnel was made again the Carrier reports %+v", got)
	}
	expectReset(t, third, "the Interface in use was made again under its name")

	// Facts that make an interface unusable: it is down, or has no address.
	down, bare := tunnel(22), tunnel(22)
	down.Up, bare.Addrs = false, nil
	for what, tun := range map[string]seenInterface{"down": down, "without an address": bare} {
		r.set(ethernet(), tunnel(22))
		r.set(ethernet(), tun)
		if got := r.lastReport(); got.Interface != "en0" {
			t.Errorf("with the tunnel %s the Interface in use is %q", what, got.Interface)
		}
	}
	// An interface that is not allowed is never used, whatever it is.
	other := seenInterface{Name: "en7", Index: 9, Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.9.9")}}
	r.set(other)
	if got := r.lastReport(); got.Interface != "" {
		t.Fatalf("with no Allowed Interface there, the Interface in use is %q", got.Interface)
	}
	// With none, nothing is carried, whatever the gatekeeper says.
	r.acknowledge(true)
	dials = r.dialCount()
	if _, err := r.connect(farEnd, silence); !heardNothing(err) || r.dialCount() != dials {
		t.Errorf("with no Interface in use a connection gave %v and %d sockets", err, r.dialCount()-dials)
	}
	// Looking again at what has not changed reports nothing.
	reports := len(r.reports)
	r.look()
	r.look()
	if len(r.reports) != reports {
		t.Errorf("the Carrier reported %d times for interfaces that did not change", len(r.reports)-reports)
	}
}

// With no word from the gatekeeper, the Carrier takes the Interface into
// use once the lease kept under the one before has run out, and no
// sooner.
func TestWithoutTheGatekeepersWordTheInterfaceWaitsOutTheLease(t *testing.T) {
	r := newRig(t, tunnel(20), ethernet())
	r.serve()
	r.look()
	for r.now.Sub(time.Unix(1_000_000, 0)) < sandbox.LeaseDuration+proceedMargin-lookEvery {
		r.look()
	}
	if _, err := r.probe(farEnd, silence); !heardNothing(err) || r.dialCount() != 0 {
		t.Fatalf("before the lease had run out, a probe's connection gave %v and %d sockets", err, r.dialCount())
	}
	r.look()
	r.look()
	r.look()
	// The Interface is in use, for the probe: nobody said the gate is
	// open, and nothing of the sandbox's own is carried.
	if conn, err := r.probe(farEnd, 5*time.Second); err != nil {
		t.Errorf("once the lease had run out, a probe's connection: %v", err)
	} else {
		conn.Close()
	}
	dials := r.dialCount()
	if _, err := r.connect(farEnd, silence); !heardNothing(err) || r.dialCount() != dials {
		t.Errorf("with no word of the gate, a connection of the sandbox's own gave %v and %d sockets", err, r.dialCount()-dials)
	}
}

// The Carrier keeps a connection only while it is told that the gate is
// open: bytes it holds for the sandbox do not leave after a lock.
func TestItKeepsAConnectionOnlyWhileTheGateIsOpen(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	open := func() net.Conn {
		t.Helper()
		conn, err := r.connect(farEnd, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		<-accepted
		return conn
	}

	// A judgement that the gate is locked resets every flow.
	conn := open()
	r.acknowledge(false)
	expectReset(t, conn, "the gate was judged locked")
	// While it is locked, a probe's connection is still carried: it is
	// how the gate opens.
	probe, err := r.probe(farEnd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	<-accepted
	r.acknowledge(false)
	r.acknowledge(false)
	probe.SetReadDeadline(time.Now().Add(silence))
	if _, err := probe.Read(make([]byte, 1)); !timedOut(err) {
		t.Errorf("a connection made while the gate was locked was ended by the next judgement: %v", err)
	}
	probe.Close()

	// No judgement for as long as a lease lasts: the gate is not open.
	r.acknowledge(true)
	conn = open()
	for i := 0; i < int(sandbox.LeaseDuration/lookEvery)-1; i++ {
		r.look()
	}
	conn.SetReadDeadline(time.Now().Add(silence))
	if _, err := conn.Read(make([]byte, 1)); !timedOut(err) {
		t.Fatalf("a connection was ended before a lease's duration without a judgement: %v", err)
	}
	r.look()
	r.look()
	r.look()
	expectReset(t, conn, "nobody judged the gate for as long as a lease lasts")

	// A judgement keeps it open for another lease's duration.
	r.acknowledge(true)
	conn = open()
	for i := 0; i < 3*int(sandbox.LeaseDuration/lookEvery); i++ {
		r.look()
		if i%10 == 0 {
			r.acknowledge(true)
		}
	}
	conn.SetReadDeadline(time.Now().Add(silence))
	if _, err := conn.Read(make([]byte, 1)); !timedOut(err) {
		t.Errorf("a connection was ended while the gate was judged open: %v", err)
	}
}

// carries reports whether the far end reads what the sandbox writes on a
// connection, within the time the tests wait to say that nothing came.
func carries(conn, far net.Conn, what string) bool {
	go conn.Write([]byte(what))
	far.SetReadDeadline(time.Now().Add(silence))
	buf := make([]byte, len(what))
	_, err := io.ReadFull(far, buf)
	return err == nil && string(buf) == what
}

// arrives waits for the far end to read exactly what is expected.
func arrives(t *testing.T, far net.Conn, want, when string) {
	t.Helper()
	far.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(far, buf); err != nil || string(buf) != want {
		t.Fatalf("%s the far end read %q (%v), want %q", when, buf, err, want)
	}
}

// ends waits for the far end to read the end of what the sandbox sends,
// and nothing before it.
func ends(t *testing.T, far net.Conn, when string) {
	t.Helper()
	far.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := far.Read(make([]byte, 64)); n != 0 || err != io.EOF {
		t.Fatalf("%s the far end read %d bytes (%v), want the end of what the sandbox sends", when, n, err)
	}
}

// Under a Hold the Carrier keeps the connections it has and sends on
// nothing the sandbox sends on them, the end of what it sends no more
// than its bytes: that waits, in the order it came, and leaves once the
// gate is judged open again. What the far end sends still arrives. A
// probe's connection, known by its source port, waits for nothing.
func TestUnderAHoldWhatTheSandboxSendsWaits(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	open := func() (net.Conn, net.Conn) {
		t.Helper()
		conn, err := r.connect(farEnd, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return conn, <-accepted
	}

	conn, far := open()
	if !carries(conn, far, "open") {
		t.Fatal("under an open gate the connection carried nothing")
	}
	// A second connection, on which the sandbox sends nothing but its end.
	quiet, quietFar := open()
	r.hold()
	if carries(conn, far, "held, ") {
		t.Fatal("under a Hold, what the sandbox sent reached the far end")
	}
	// The far end's bytes still arrive.
	go far.Write([]byte("down"))
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if buf := make([]byte, 4); func() bool { _, err := io.ReadFull(conn, buf); return err != nil || string(buf) != "down" }() {
		t.Fatal("under a Hold, what the far end sent did not reach the sandbox")
	}
	// More is sent, and the sandbox ends its side: nothing leaves, and
	// the next judgement that the Hold lasts changes nothing.
	conn.Write([]byte("then more"))
	conn.(interface{ CloseWrite() error }).CloseWrite()
	r.hold()
	far.SetReadDeadline(time.Now().Add(silence))
	if n, err := far.Read(make([]byte, 64)); !timedOut(err) {
		t.Fatalf("under a Hold the far end read %d bytes (%v), want nothing, and no end", n, err)
	}
	// An end with no bytes before it waits as they do: it is what the
	// sandbox sends, and a FIN leaves this Mac as a byte does.
	quiet.(interface{ CloseWrite() error }).CloseWrite()
	quietFar.SetReadDeadline(time.Now().Add(silence))
	if n, err := quietFar.Read(make([]byte, 64)); !timedOut(err) {
		t.Fatalf("under a Hold the far end read %d bytes (%v) of a connection the sandbox ended, want no end", n, err)
	}

	// A probe's connection is made under the Hold, and carried.
	probe, err := r.probe(farEnd, 5*time.Second)
	if err != nil {
		t.Fatalf("a probe's connection under a Hold: %v", err)
	}
	probeFar := <-accepted
	if !carries(probe, probeFar, "probe") {
		t.Error("under a Hold a probe's connection carried nothing")
	}
	// A connection of the sandbox's own is not: no socket is made for it.
	dials := r.dialCount()
	if _, err := r.connect(netip.MustParseAddrPort("198.51.101.21:443"), silence); !heardNothing(err) || r.dialCount() != dials {
		t.Errorf("under a Hold a connection of the sandbox's own gave %v and %d sockets", err, r.dialCount()-dials)
	}

	// Open again: what waited leaves, in the order it came, and after it
	// the end of what the sandbox sent.
	r.acknowledge(true)
	arrives(t, far, "held, then more", "once the gate was open again")
	ends(t, far, "after what had waited,")
	ends(t, quietFar, "once the gate was open again")
}

// What waited under a Hold never leaves when the gate is then judged
// locked with none: every flow is reset, the probe's too.
func TestWhatWaitedUnderAHoldIsDroppedByALock(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	conn, err := r.connect(farEnd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	far := <-accepted
	r.hold()
	probe, err := r.probe(farEnd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	<-accepted
	conn.Write([]byte("never"))
	time.Sleep(silence / 4)
	r.acknowledge(false)
	expectReset(t, conn, "the gate was judged locked with no Hold")
	expectReset(t, probe, "the gate was judged locked with no Hold")
	far.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := far.Read(make([]byte, 16)); n != 0 || err == nil {
		t.Errorf("after the lock the far end read %d bytes (%v) of what had waited", n, err)
	}
}

// The Carrier sends on what the sandbox sends only for as long as the
// lease it was last told of runs: past that, with no judgement, it
// waits as under a Hold, and the next judgement that the gate is open
// lets it leave.
func TestWhatTheSandboxSendsWaitsOnceTheLeaseItWasToldOfIsOver(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	conn, err := r.connect(farEnd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	far := <-accepted
	judge := func(leaseFor time.Duration) {
		report := r.lastReport()
		r.c.judge(sandbox.CarrierJudgement{Open: true, LeaseFor: leaseFor, Interface: report.Interface, InterfaceChange: report.InterfaceChange})
	}

	judge(2 * time.Second)
	r.pass(2*time.Second - time.Millisecond)
	if !carries(conn, far, "in time") {
		t.Fatal("while the lease it was told of ran, the Carrier sent nothing on")
	}
	r.pass(time.Millisecond)
	if carries(conn, far, "late") {
		t.Fatal("once the lease it was told of was over, the Carrier sent on what the sandbox sent")
	}
	// The connection is kept: the gate was judged less than a lease's
	// duration ago.
	conn.SetReadDeadline(time.Now().Add(silence))
	if _, err := conn.Read(make([]byte, 1)); !timedOut(err) {
		t.Fatalf("the connection was ended when the lease the Carrier was told of was over: %v", err)
	}
	judge(time.Second)
	arrives(t, far, "late", "once the gate was judged open again")

	// An open gate with no lease to run lets nothing leave.
	judge(0)
	if carries(conn, far, "none") {
		t.Error("a gate judged open with no lease to run let the sandbox's bytes leave")
	}
}

// A Hold keeps nothing that the gate's other judgements end: a Hold of
// another Interface in use, a Hold nobody judged for as long as a lease
// lasts, and a change of the Interface in use.
func TestWhatEndsTheConnectionsUnderAHold(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	open := func() net.Conn {
		t.Helper()
		conn, err := r.connect(farEnd, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		<-accepted
		return conn
	}

	conn := open()
	r.c.judge(sandbox.CarrierJudgement{Held: true, Interface: "en0", InterfaceChange: 7})
	expectReset(t, conn, "the Hold was of another Interface in use")

	// Nobody judges for as long as a lease lasts.
	r.acknowledge(true)
	conn = open()
	r.hold()
	for i := 0; i < int(sandbox.LeaseDuration/lookEvery)+3; i++ {
		r.look()
	}
	expectReset(t, conn, "nobody judged the gate for as long as a lease lasts, under a Hold")

	// The Interface in use changes under a Hold.
	r.acknowledge(true)
	conn = open()
	r.hold()
	r.set(ethernet())
	expectReset(t, conn, "the Interface in use changed under a Hold")
}

// A sandbox may hold only so many flows at once. Beyond them a new
// connection hears nothing.
func TestFlowsAreCapped(t *testing.T) {
	r := ready(t)
	r.c.maxFlows = 8
	accepted := r.serve()
	var held, far []net.Conn
	for i := 0; i < 8; i++ {
		conn, err := r.connect(farEnd, 5*time.Second)
		if err != nil {
			t.Fatalf("connection %d of 8: %v", i+1, err)
		}
		held = append(held, conn)
		far = append(far, <-accepted)
	}
	if _, err := r.connect(farEnd, silence); !heardNothing(err) {
		t.Errorf("a ninth connection heard %v, want nothing", err)
	}
	// A flow that ends, at both its ends, makes room for another.
	held[0].Close()
	far[0].Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := r.connect(farEnd, silence)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after a flow ended there was no room for another: %v", err)
		}
	}
	// Flows that are being made count too: a far end that does not answer
	// does not let a sandbox hold more.
	r.mu.Lock()
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r.mu.Unlock()
	before := r.dialCount()
	for i := 0; i < 20; i++ {
		go r.connect(netip.AddrPortFrom(farEnd.Addr(), uint16(1000+i)), 2*silence)
	}
	time.Sleep(silence)
	if made := r.dialCount() - before; made > 8 {
		t.Errorf("with 8 flows allowed, %d sockets were being made at once", made)
	}
}

// dnsQueryPacket builds a standard DNS query wire message for tests.
func dnsQueryPacket(t *testing.T, id uint16, name string, qtype dnsmessage.Type, qclass dnsmessage.Class, extra ...dnsmessage.Resource) []byte {
	t.Helper()
	b, err := (&dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName(name),
			Type:  qtype,
			Class: qclass,
		}},
		Additionals: extra,
	}).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// serveDNSStub serves RFC 1035 TCP-framed DNS replies for tests, returning
// the parsed upstream request seen (so tests can verify EDNS0 stripping
// and transaction-ID randomization).
func serveDNSStub(onQuery func(dnsmessage.Message)) func(ctx context.Context, d dialed) (net.Conn, error) {
	return func(ctx context.Context, d dialed) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			var hdr [2]byte
			if _, err := io.ReadFull(far, hdr[:]); err != nil {
				return
			}
			n := int(binary.BigEndian.Uint16(hdr[:]))
			raw := make([]byte, n)
			if _, err := io.ReadFull(far, raw); err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(raw); err != nil || len(req.Questions) != 1 {
				return
			}
			if onQuery != nil {
				onQuery(req)
			}
			q := req.Questions[0]
			reply := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 req.ID,
					Response:           true,
					RecursionDesired:   true,
					RecursionAvailable: true,
				},
				Questions: []dnsmessage.Question{q},
			}
			switch q.Type {
			case dnsmessage.TypeA:
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 114, 42}},
				}}
			case dnsmessage.TypeAAAA:
				reply.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AAAAResource{AAAA: [16]byte{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}},
				}}
			}
			packed, err := reply.Pack()
			if err != nil {
				return
			}
			framed := make([]byte, 2+len(packed))
			binary.BigEndian.PutUint16(framed[:2], uint16(len(packed)))
			copy(framed[2:], packed)
			_, _ = far.Write(framed)
		}()
		return near, nil
	}
}

// A name query is validated against the allowlist and carried to the
// sandbox's Resolver over a bound TCP socket on the Interface in use.
func TestANameQueryIsCarriedToTheResolver(t *testing.T) {
	r := ready(t)
	r.mu.Lock()
	r.answer = serveDNSStub(nil)
	r.mu.Unlock()
	query := func(to netip.AddrPort, payload []byte) ([]byte, error) {
		conn, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: to.Port()}, ipv4.ProtocolNumber)
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		conn.Write(payload)
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		return buf[:n], err
	}
	to := netip.AddrPortFrom(resolver, 53)
	rawA := dnsQueryPacket(t, 0x4242, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET)
	got, err := query(to, rawA)
	if err != nil {
		t.Fatalf("a name query failed: %v", err)
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(got); err != nil || !parsed.Response || parsed.ID != 0x4242 || len(parsed.Answers) != 1 {
		t.Fatalf("a name query came back as %+v (%v)", parsed, err)
	}
	if a := parsed.Answers[0].Body.(*dnsmessage.AResource).A; a != [4]byte{203, 0, 114, 42} {
		t.Errorf("answer IP = %v, want 203.0.114.42", a)
	}
	if dials := r.dialsTo(to.String()); len(dials) != 1 || dials[0] != (dialed{20, "tcp4", to.String()}) {
		t.Errorf("the name query's sockets are %+v, want one bound tcp4 to resolver:53", dials)
	}
	// Other UDP is not carried, to the resolver or to anyone.
	before := r.dialCount()
	for _, other := range []string{"1.1.1.1:443", "8.8.8.8:53", "198.51.101.20:53"} {
		if got, err := query(netip.MustParseAddrPort(other), rawA); err == nil {
			t.Errorf("UDP to %s was answered: %x", other, got)
		}
	}
	if r.dialCount() != before {
		t.Errorf("UDP that is no name query to the resolver made %d sockets", r.dialCount()-before)
	}

	// Under a Hold a name query of the sandbox's own is not sent on, and
	// the probe's, from one of its source ports, is.
	r.hold()
	if got, err := query(to, rawA); err == nil || r.dialCount() != before {
		t.Errorf("under a Hold a name query was answered %x, and made %d sockets", got, r.dialCount()-before)
	}
	conn, err := gonet.DialUDP(r.sandbox, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(sandbox.SandboxAddress.As4()), Port: sandbox.ProbeSourcePortFirst}, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: to.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write(rawA)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("under a Hold the probe's name query failed: %v", err)
	}
	var probeReply dnsmessage.Message
	if err := probeReply.Unpack(buf[:n]); err != nil || probeReply.ID != 0x4242 || len(probeReply.Answers) != 1 {
		t.Errorf("under a Hold the probe's name query came back as %+v (%v)", probeReply, err)
	}
}

// The configuration a Carrier is given is checked before anything is
// carried.
func TestTheConfigurationIsChecked(t *testing.T) {
	good := sandbox.CarrierConfig{AllowedInterfaces: []string{"en0"}, Resolver: "1.1.1.1", InterfaceExits: map[string][]string{"en0": {"203.0.114.9"}}}
	if _, err := newCarrier(good); err != nil {
		t.Fatal(err)
	}
	for what, change := range map[string]func(*sandbox.CarrierConfig){
		"no Interface":                func(c *sandbox.CarrierConfig) { c.AllowedInterfaces = nil },
		"a resolver that is a name":   func(c *sandbox.CarrierConfig) { c.Resolver = "dns.example.com" },
		"a private resolver":          func(c *sandbox.CarrierConfig) { c.Resolver = "192.168.0.1" },
		"an exit address that is not": func(c *sandbox.CarrierConfig) { c.InterfaceExits = map[string][]string{"en0": {"example.com"}} },
		"exit addresses on an Interface that is not allowed": func(c *sandbox.CarrierConfig) {
			c.InterfaceExits = map[string][]string{"utun4": {"203.0.114.9"}}
		},
		"stand-in addresses at an Interface that is not allowed": func(c *sandbox.CarrierConfig) {
			c.StandInInterfaces = []string{"utun4"}
		},
	} {
		cfg := good
		change(&cfg)
		if _, err := newCarrier(cfg); err == nil {
			t.Errorf("a configuration with %s was taken", what)
		}
	}
}

// The real look and the real dial, on this Mac: loopback is up and has
// an address, and a socket bound to it leads to no public address.
func TestTheRealLookAndTheBoundDial(t *testing.T) {
	seen := lookAtInterfaces()
	var lo seenInterface
	for _, s := range seen {
		if s.Name == "lo0" {
			lo = s
		}
	}
	if !lo.Up || len(lo.Addrs) == 0 || lo.Addrs[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("this Mac's loopback is seen as %+v", lo)
	}
	if got := choose([]string{"nothere0", "lo0"}, seen); got != (chosen{name: "lo0", index: lo.Index, addrs: joinAddrs(lo.Addrs)}) {
		t.Errorf("of an interface that is not there and loopback, %+v is chosen", got)
	}
	if !ownAddresses(seen)[netip.MustParseAddr("127.0.0.1")] {
		t.Error("127.0.0.1 is not one of this Mac's own addresses")
	}
	// Bound to loopback, a local connection succeeds and carries
	// IP_BOUND_IF == lo.Index when read back from the kernel.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			io.Copy(io.Discard, c)
		}
	}()
	localConn, err := dialBound(context.Background(), lo.Index, "tcp4", ln.Addr().String())
	if err != nil {
		t.Fatalf("a socket bound to loopback did not reach 127.0.0.1: %v", err)
	}
	raw, err := localConn.(*net.TCPConn).SyscallConn()
	if err != nil {
		localConn.Close()
		t.Fatal(err)
	}
	var boundIf int
	var optErr error
	if err := raw.Control(func(fd uintptr) {
		boundIf, optErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_BOUND_IF)
	}); err != nil || optErr != nil {
		localConn.Close()
		t.Fatalf("reading IP_BOUND_IF back: %v / %v", err, optErr)
	}
	localConn.Close()
	if boundIf != lo.Index {
		t.Errorf("IP_BOUND_IF on socket bound to lo0 (%d) read back as %d", lo.Index, boundIf)
	}
	// Bound to loopback, a public address is unreachable at once: nothing
	// leaves this Mac, by loopback or by another way.
	began := time.Now()
	conn, err := dialBound(context.Background(), lo.Index, "tcp4", "198.51.101.20:443")
	if err == nil {
		conn.Close()
		t.Fatal("a socket bound to loopback reached a public address")
	}
	if !errors.Is(err, syscall.ENETUNREACH) && !errors.Is(err, syscall.EHOSTUNREACH) || time.Since(began) > 2*time.Second {
		t.Errorf("a socket bound to loopback failed with %v after %s", err, time.Since(began))
	}
	// Bound to an interface that is not there, no socket is made.
	if conn, err := dialBound(context.Background(), 987654, "tcp4", "198.51.101.20:443"); err == nil {
		conn.Close()
		t.Error("a socket bound to no interface was made")
	}
}

// carrierSocketViolations checks one Go file of cmd/carrier for any
// unbound dial, listener, name lookup, raw socket syscall, or forbidden
// import, resolving local package aliases to their import paths.
func carrierSocketViolations(name string, file *ast.File) (violations []string, dialers, bound, viaField, selectors int) {
	imports := map[string]string{}
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		switch {
		case importPath == "net/http", importPath == "os/exec", importPath == "net/rpc", importPath == "net/smtp",
			importPath == "crypto/tls", importPath == "golang.org/x/sys/unix", strings.HasPrefix(importPath, "golang.org/x/net/"):
			violations = append(violations, "imports "+importPath)
		}
		local := path.Base(importPath)
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if local == "." {
			violations = append(violations, "dot-imports "+importPath)
			continue
		}
		if local != "_" {
			imports[local] = importPath
		}
	}
	pkgPath := func(sel *ast.SelectorExpr) string {
		pkg, _ := sel.X.(*ast.Ident)
		if pkg == nil {
			return ""
		}
		return imports[pkg.Name]
	}
	forbiddenNet := map[string]bool{
		"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true,
		"Listen": true, "ListenTCP": true, "ListenUDP": true, "ListenPacket": true, "ListenIP": true, "ListenUnix": true, "ListenConfig": true,
		"FileConn": true, "FileListener": true, "FilePacketConn": true, "Accept": true,
		"LookupHost": true, "LookupIP": true, "LookupAddr": true, "LookupCNAME": true, "LookupTXT": true,
		"LookupSRV": true, "LookupMX": true, "LookupNS": true, "LookupNetIP": true, "LookupIPAddr": true, "LookupPort": true,
		"ResolveTCPAddr": true, "ResolveUDPAddr": true, "ResolveIPAddr": true, "ResolveUnixAddr": true,
		"Resolver": true, "DefaultResolver": true,
	}
	forbiddenSyscall := map[string]bool{
		"Socket": true, "Socketpair": true, "Connect": true, "Bind": true, "Listen": true, "Accept": true,
		"Sendto": true, "Sendmsg": true, "SendmsgN": true, "Syscall": true, "Syscall6": true, "RawSyscall": true, "RawSyscall6": true,
	}
	controlled := map[*ast.SelectorExpr]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := lit.Type.(*ast.SelectorExpr)
		if !ok || pkgPath(sel) != "net" || sel.Sel.Name != "Dialer" {
			return true
		}
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if key, _ := kv.Key.(*ast.Ident); key != nil && key.Name == "Control" {
					controlled[sel] = true
				}
			}
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.SelectorExpr:
			selectors++
			p := pkgPath(node)
			switch p {
			case "net":
				if forbiddenNet[node.Sel.Name] {
					violations = append(violations, "uses net."+node.Sel.Name)
				}
				if node.Sel.Name == "Dialer" {
					dialers++
					if name != "dial.go" {
						violations = append(violations, "makes a net.Dialer outside dial.go")
					}
					if !controlled[node] {
						violations = append(violations, "makes a net.Dialer without Control")
					}
				}
			case "syscall":
				if forbiddenSyscall[node.Sel.Name] {
					violations = append(violations, "uses syscall."+node.Sel.Name)
				}
				if node.Sel.Name == "IP_BOUND_IF" {
					bound++
				}
			}
		case *ast.CallExpr:
			if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "dialBound" {
					viaField++
					if name != "dial.go" {
						violations = append(violations, "calls dialBound outside dial.go")
					}
				}
				// The gVisor stack's own listeners and dials are the
				// sandbox's side, not this Mac's: only the forwarders are used.
				if pkgPath(sel) == "gvisor.dev/gvisor/pkg/tcpip/adapters/gonet" && (strings.HasPrefix(sel.Sel.Name, "Dial") || strings.HasPrefix(sel.Sel.Name, "Listen")) {
					violations = append(violations, "uses gonet."+sel.Sel.Name)
				}
			}
		}
		return true
	})
	return violations, dialers, bound, viaField, selectors
}

// The Carrier makes every socket in one function, bound to an interface;
// it never dials unbound, never listens, and never resolves a name.
func TestEverySocketIsBoundAndNothingListens(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files, dialers, bound, viaField, selectors := 0, 0, 0, 0, 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files++
		violations, d, b, vf, s := carrierSocketViolations(name, file)
		dialers += d
		bound += b
		viaField += vf
		selectors += s
		for _, v := range violations {
			t.Errorf("%s %s: the Carrier makes sockets in one function, bound, and takes none", name, v)
		}
	}
	if files < 5 || selectors < 200 {
		t.Fatalf("read %d files with %d names: the test would prove little", files, selectors)
	}
	if dialers != 1 || bound != 1 || viaField != 1 {
		t.Errorf("the Carrier has %d dialers, binds in %d places and asks for a socket in %d: want one of each", dialers, bound, viaField)
	}

	// The guard must catch aliased net/syscall socket calls and unbound dialers.
	sample := `package main
import (n "net"; s "syscall"; "crypto/tls")
func f() {
	n.Dial("tcp", "1.1.1.1:443")
	n.ResolveTCPAddr("tcp", "example.com:443")
	_ = n.Dialer{}
	s.Socket(0, 0, 0)
	s.Connect(0, nil)
	tls.Dial("tcp", "1.1.1.1:443", nil)
}`
	file, err := parser.ParseFile(token.NewFileSet(), "carrier.go", sample, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, _, _, _, _ := carrierSocketViolations("carrier.go", file)
	joined := strings.Join(got, ", ")
	for _, want := range []string{"imports crypto/tls", "uses net.Dial", "uses net.ResolveTCPAddr", "makes a net.Dialer outside dial.go", "makes a net.Dialer without Control", "uses syscall.Socket", "uses syscall.Connect"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the guard missed %q in sample: got %q", want, joined)
		}
	}
}

// The Carrier Wall: what the profile allows, line by line. A change to
// it is a change to what a Carrier can do of this Mac.
func TestTheCarrierWall(t *testing.T) {
	data, err := os.ReadFile("carrier.sb")
	if err != nil {
		t.Fatal(err)
	}
	var rules []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, ";") {
			rules = append(rules, line)
		}
	}
	want := []string{
		`(version 1)`,
		`(deny default)`,
		`(allow process-exec (literal (param "CARRIER")))`,
		`(deny process-info*)`,
		`(allow process-info* (target self))`,
		`(allow file-read* (literal (param "CARRIER")))`,
		`(allow file-read* file-test-existence file-map-executable (literal "/") (subpath "/usr/lib") (subpath "/System"))`,
		`(deny file-read* file-test-existence file-map-executable (subpath "/System/Volumes"))`,
		`(allow file-read* file-test-existence file-map-executable (subpath "/System/Volumes/Preboot/Cryptexes"))`,
		`(allow file-read-metadata file-test-existence (literal "/System/Volumes") (literal "/System/Volumes/Preboot") (literal "/usr") (path-ancestors (param "CARRIER")))`,
		`(allow sysctl-read (sysctl-name "hw.ncpu" "hw.activecpu" "hw.physicalcpu" "hw.physicalcpu_max" "hw.logicalcpu" "hw.logicalcpu_max" "hw.memsize" "hw.pagesize" "hw.pagesize_compat" "hw.cputype" "hw.cpusubtype" "hw.cpufamily" "hw.cpu64bit_capable" "hw.byteorder" "hw.cachelinesize" "hw.l1icachesize" "hw.l1dcachesize" "hw.l2cachesize" "hw.l3cachesize" "hw.machine" "hw.model" "hw.targettype" "hw.nperflevels" "kern.osrelease" "kern.ostype" "kern.osversion" "kern.osproductversion" "kern.osproductversioncompat" "kern.version" "kern.maxfilesperproc" "kern.usrstack64" "kern.secure_kernel" "sysctl.proc_translated") (sysctl-name-prefix "hw.optional.") (sysctl-name-prefix "hw.perflevel") (sysctl-name-prefix "machdep.cpu.") (sysctl-name-prefix "net.routetable."))`,
		`(allow network-outbound (remote ip "*:*"))`,
		`(deny network-outbound (remote ip "localhost:*"))`,
	}
	if strings.Join(rules, "\n") != strings.Join(want, "\n") {
		t.Errorf("the Carrier Wall's rules are\n%s\nwant\n%s", strings.Join(rules, "\n"), strings.Join(want, "\n"))
	}
}

// writeSpy records the writes the Carrier makes on a far-end socket.
type writeSpy struct {
	net.Conn
	mu    sync.Mutex
	begun int64
	done  int64
	under bool
}

func (s *writeSpy) Write(p []byte) (int, error) {
	s.mu.Lock()
	s.begun += int64(len(p))
	s.under = true
	s.mu.Unlock()
	n, err := s.Conn.Write(p)
	s.mu.Lock()
	s.done += int64(n)
	s.under = false
	s.mu.Unlock()
	return n, err
}

func (s *writeSpy) CloseWrite() error { return s.Conn.(*net.UnixConn).CloseWrite() }

// A write that is under way when a Hold begins is interrupted at once:
// no new write begins under the Hold, only what the OS socket buffer
// already accepted leaves, and unwritten bytes resume intact once the
// gate opens again.
func TestAWriteUnderWayStopsUnderAHoldAndResumes(t *testing.T) {
	r := ready(t)
	accepted := make(chan net.Conn, 1)
	var out *writeSpy
	r.mu.Lock()
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		near, far, err := socketPair()
		if err != nil {
			return nil, err
		}
		near.(*net.UnixConn).SetWriteBuffer(4096)
		out = &writeSpy{Conn: near}
		accepted <- far
		return out, nil
	}
	r.mu.Unlock()
	conn, err := r.connect(farEnd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	far := <-accepted
	defer far.Close()

	// Send a deterministic byte stream from the sandbox.
	const totalSend = 1 << 20
	payload := make([]byte, totalSend)
	for i := range payload {
		payload[i] = byte(i%251 + 1)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, werr := conn.Write(payload)
		writeDone <- werr
	}()

	got := make([]byte, 0, totalSend)
	readExact := func(n int) {
		t.Helper()
		buf := make([]byte, n)
		if _, err := io.ReadFull(far, buf); err != nil {
			t.Fatal(err)
		}
		got = append(got, buf...)
	}
	readExact(600 << 10)
	time.Sleep(300 * time.Millisecond)
	readExact(24 << 10)
	time.Sleep(200 * time.Millisecond)

	out.mu.Lock()
	begun := out.begun
	out.mu.Unlock()

	r.hold()
	time.Sleep(100 * time.Millisecond)
	underHold := 0
	buf := make([]byte, 64<<10)
	for {
		far.SetReadDeadline(time.Now().Add(silence))
		n, err := far.Read(buf)
		if n > 0 {
			got = append(got, buf[:n]...)
			underHold += n
		}
		if err != nil {
			break
		}
	}
	out.mu.Lock()
	begunAfter := out.begun
	underAfter := out.under
	out.mu.Unlock()
	if begunAfter != begun {
		t.Errorf("the Carrier began a new write under the Hold: begun %d -> %d", begun, begunAfter)
	}
	if underAfter {
		t.Error("a write remained blocked under the Hold instead of being interrupted")
	}
	if underHold > 16<<10 {
		t.Errorf("the far end read %d bytes after the Hold began, exceeding socket buffer bound", underHold)
	}

	// Open the gate again: the remaining bytes must arrive in exact order.
	r.acknowledge(true)
	far.SetReadDeadline(time.Now().Add(5 * time.Second))
	rest := make([]byte, totalSend-len(got))
	if _, err := io.ReadFull(far, rest); err != nil {
		t.Fatalf("after reopening, reading remaining %d bytes failed: %v", len(rest), err)
	}
	got = append(got, rest...)
	if err := <-writeDone; err != nil {
		t.Fatalf("sandbox write failed: %v", err)
	}
	for i := range payload {
		if got[i] != payload[i] {
			t.Fatalf("stream corrupted at byte %d: got %d, want %d", i, got[i], payload[i])
		}
	}
}

// Answered DNS queries end their flow immediately, and probes have
// their own bounded quota so sandbox traffic cannot starve them.
func TestAnsweredNameQueriesDoNotStarveTheProbe(t *testing.T) {
	r := ready(t)
	r.c.maxFlows = 8
	r.c.maxProbeFlows = 2
	r.mu.Lock()
	dnsAnswer := serveDNSStub(nil)
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		if d.address == netip.AddrPortFrom(resolver, 53).String() {
			return dnsAnswer(ctx, d)
		}
		near, far, err := socketPair()
		if err != nil {
			return nil, err
		}
		r.mu.Lock()
		r.served = append(r.served, far)
		r.mu.Unlock()
		return near, nil
	}
	r.mu.Unlock()

	to := netip.AddrPortFrom(resolver, 53)
	for i := range 8 {
		conn, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: to.Port()}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		id := uint16(0x1000 + i)
		conn.Write(dnsQueryPacket(t, id, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET))
		conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		conn.Close()
		var parsed dnsmessage.Message
		if err != nil || parsed.Unpack(buf[:n]) != nil || parsed.ID != id || len(parsed.Answers) != 1 {
			t.Fatalf("query %d: %+v (%v)", i, parsed, err)
		}
	}
	// Answered DNS flows must be released promptly.
	waitDrained := func(what string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for {
			r.c.mu.Lock()
			held := len(r.c.flows)
			r.c.mu.Unlock()
			if held == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("after %s, Carrier still holds %d flows", what, held)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitDrained("8 answered DNS queries")

	// Two back-to-back queries on one UDP socket (glibc A + AAAA) must
	// both receive their replies, and the flow must still end promptly.
	dual, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: to.Port()}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	dual.Write(dnsQueryPacket(t, 0x2001, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET))
	dual.Write(dnsQueryPacket(t, 0x2002, "example.com.", dnsmessage.TypeAAAA, dnsmessage.ClassINET))
	got := map[uint16]bool{}
	for range 2 {
		dual.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 512)
		n, err := dual.Read(buf)
		if err != nil {
			t.Fatalf("dual DNS query on one UDP socket missed a reply (got %v): %v", got, err)
		}
		var parsed dnsmessage.Message
		if err := parsed.Unpack(buf[:n]); err != nil || len(parsed.Answers) != 1 {
			t.Fatalf("dual DNS reply malformed: %+v (%v)", parsed, err)
		}
		got[parsed.ID] = true
	}
	dual.Close()
	if !got[0x2001] || !got[0x2002] {
		t.Fatalf("dual DNS replies = %v, want both A (0x2001) and AAAA (0x2002) answers", got)
	}
	waitDrained("dual DNS query")

	// Fill all sandbox TCP flow slots: probes still succeed via their
	// separate bounded quota, up to maxProbeFlows.
	var sandboxConns []net.Conn
	for range 8 {
		c, err := r.connect(farEnd, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		sandboxConns = append(sandboxConns, c)
	}
	defer func() {
		for _, c := range sandboxConns {
			c.Close()
		}
	}()
	p1, err := r.probe(farEnd, 2*time.Second)
	if err != nil {
		t.Fatalf("probe 1 starved while sandbox flows full: %v", err)
	}
	defer p1.Close()
	p2, err := r.probe(farEnd, 2*time.Second)
	if err != nil {
		t.Fatalf("probe 2 starved while sandbox flows full: %v", err)
	}
	defer p2.Close()
	// A third probe exceeds maxProbeFlows (2) and is refused silently.
	if p3, err := r.probe(farEnd, silence); err == nil {
		p3.Close()
		t.Error("probe beyond maxProbeFlows was admitted")
	}
}

// Under a Hold, a sandbox reset (RST) is held back from the far end
// until the gate opens again (or locks).
func TestASandboxResetWaitsUnderAHold(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	var wq waiter.Queue
	ep, terr := r.sandbox.NewEndpoint(tcp.ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if terr != nil {
		t.Fatal(terr)
	}
	entry, ch := waiter.NewChannelEntry(waiter.WritableEvents)
	wq.EventRegister(&entry)
	terr = ep.Connect(tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(farEnd.Addr().As4()), Port: farEnd.Port()})
	if _, ok := terr.(*tcpip.ErrConnectStarted); !ok && terr != nil {
		t.Fatal(terr)
	}
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatal("no connection")
	}
	wq.EventUnregister(&entry)
	far := <-accepted
	r.hold()

	// Sandbox aborts (sends RST) under Hold: nothing reaches far end.
	ep.Abort()
	far.SetReadDeadline(time.Now().Add(silence))
	if n, err := far.Read(make([]byte, 16)); !timedOut(err) {
		t.Fatalf("under a Hold, the sandbox's reset ended the far end's side at once: read %d, %v", n, err)
	}
	// Once the gate opens again, the held reset reaches the far end.
	r.acknowledge(true)
	far.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := far.Read(make([]byte, 16)); err == nil || timedOut(err) {
		t.Fatalf("after reopening, held reset did not reach far end: read %d, %v", n, err)
	}
}

// An in-flight non-probe TCP dial is canceled immediately when the
// Carrier enters a Hold, while a probe's dial is not canceled.
func TestAnInFlightDialIsCanceledByAHold(t *testing.T) {
	r := ready(t)
	dialStarted := make(chan context.Context, 2)
	r.mu.Lock()
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		dialStarted <- ctx
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r.mu.Unlock()

	go r.connect(farEnd, 5*time.Second)
	sandboxDialCtx := <-dialStarted
	r.hold()
	select {
	case <-sandboxDialCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight non-probe TCP dial was not canceled on Hold")
	}

	// A probe dial under Hold is NOT canceled by Hold.
	go r.probe(farEnd, 2*time.Second)
	probeDialCtx := <-dialStarted
	r.hold()
	select {
	case <-probeDialCtx.Done():
		t.Error("probe TCP dial was canceled by Hold")
	case <-time.After(150 * time.Millisecond):
	}
}

// Wall-clock sleep or a backward wall-clock step expires the Carrier's
// open lease and stale judgement immediately, and LeaseFor is clamped
// to LeaseDuration.
func TestWallClockSleepAndLongLeaseClamp(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	conn, err := r.connect(farEnd, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	far := <-accepted
	defer far.Close()

	// LeaseFor longer than LeaseDuration is clamped to LeaseDuration.
	report := r.lastReport()
	r.c.judge(sandbox.CarrierJudgement{
		Open:            true,
		LeaseFor:        time.Hour,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
	})
	r.pass(sandbox.LeaseDuration)
	if carries(conn, far, "too-long") {
		t.Fatal("LeaseFor longer than LeaseDuration was not clamped")
	}

	// Backward wall-clock step fails closed immediately.
	base := time.Now()
	r.mu.Lock()
	r.now = base
	r.mu.Unlock()
	r.c.judge(sandbox.CarrierJudgement{
		Open:            true,
		LeaseFor:        sandbox.LeaseDuration,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
	})
	r.mu.Lock()
	r.now = base.Round(0).Add(-time.Second)
	r.mu.Unlock()
	if carries(conn, far, "backward") {
		t.Fatal("backward wall-clock step left the Carrier open")
	}

	// Wall-clock jump across sleep (Round(0) advances past LeaseDuration)
	// expires open lease and stale judgement immediately.
	r.mu.Lock()
	r.now = base
	r.mu.Unlock()
	r.c.judge(sandbox.CarrierJudgement{
		Open:            true,
		LeaseFor:        sandbox.LeaseDuration,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
	})
	slept := base.Round(0).Add(sandbox.LeaseDuration + time.Second)
	r.mu.Lock()
	r.now = slept
	r.mu.Unlock()
	r.c.lookOnce()
	expectReset(t, conn, "wall clock jumped past LeaseDuration across sleep")
}

// Stalled flows have bounded buffer memory per flow.
func TestMemoryHeldPerFlowIsBounded(t *testing.T) {
	r := ready(t)
	// Keep the test's own sandbox stack buffers small so HeapAlloc
	// reflects what the Carrier itself holds per stalled flow.
	smallRecv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 16 << 10, Max: 16 << 10}
	smallSend := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 16 << 10, Max: 16 << 10}
	r.sandbox.SetTransportProtocolOption(tcp.ProtocolNumber, &smallRecv)
	r.sandbox.SetTransportProtocolOption(tcp.ProtocolNumber, &smallSend)

	const flows = 32
	r.c.maxFlows = flows
	accepted := r.serve()
	var conns, fars []net.Conn
	for i := range flows {
		conn, err := r.connect(netip.AddrPortFrom(farEnd.Addr(), uint16(2000+i)), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, conn)
		fars = append(fars, <-accepted)
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
		for _, f := range fars {
			f.Close()
		}
	}()
	runtime.GC()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := range fars {
		wg.Add(2)
		go func(far net.Conn) {
			defer wg.Done()
			chunk := make([]byte, 32<<10)
			for {
				select {
				case <-stop:
					return
				default:
				}
				far.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
				far.Write(chunk)
			}
		}(fars[i])
		go func(conn net.Conn) {
			defer wg.Done()
			chunk := make([]byte, 32<<10)
			for {
				select {
				case <-stop:
					return
				default:
				}
				conn.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
				conn.Write(chunk)
			}
		}(conns[i])
	}
	time.Sleep(time.Second)
	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	close(stop)
	wg.Wait()
	delta := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if delta < 0 {
		delta = 0
	}
	perFlow := delta / flows
	t.Logf("%d stalled flows held %d KiB/flow of live heap", flows, perFlow>>10)
	if perFlow > 1<<20 {
		t.Errorf("stalled flows held %d KiB/flow, exceeding 1 MiB/flow bound", perFlow>>10)
	}
}

// Reading c.now() inside c.mu in lookOnce and judge ensures a
// judgement arriving while c.look() is scanning interfaces never causes
// expiredSince to see wall < 0 and reset every live flow.
func TestLookOnceWhileJudgeArrivesKeepsOpenFlows(t *testing.T) {
	c, err := newCarrier(sandbox.CarrierConfig{
		Resolver:          resolver.String(),
		AllowedInterfaces: []string{"en0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	inLook := make(chan struct{})
	releaseLook := make(chan struct{})
	base := time.Now()
	var step atomic.Int64
	c.now = func() time.Time {
		n := step.Add(1)
		return base.Add(time.Duration(n) * time.Millisecond)
	}
	en0 := []seenInterface{{Name: "en0", Index: 1, Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.0.3.10")}}}
	c.look = func() []seenInterface { return en0 }
	c.lookOnce()
	c.judge(sandbox.CarrierJudgement{Open: true, LeaseFor: sandbox.LeaseDuration, Interface: "en0", InterfaceChange: 1})

	f, ok := c.admit(40000)
	if !ok {
		t.Fatal("failed to admit flow")
	}
	defer c.forget(f)

	c.look = func() []seenInterface {
		close(inLook)
		<-releaseLook
		return en0
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.lookOnce()
	}()
	<-inLook
	// A fresh judgement arrives while lookOnce is inside c.look().
	c.judge(sandbox.CarrierJudgement{Open: true, LeaseFor: sandbox.LeaseDuration, Interface: "en0", InterfaceChange: 1})
	close(releaseLook)
	<-done

	if f.ctx.Err() != nil {
		t.Fatal("lookOnce reset a live flow when a concurrent judgement arrived during c.look()")
	}
	c.mu.Lock()
	open, flows := c.open, len(c.flows)
	c.mu.Unlock()
	if !open || flows != 1 {
		t.Fatalf("after concurrent lookOnce + judge: open=%v flows=%d, want true, 1", open, flows)
	}
}

// The Carrier strips EDNS0 options from allowed queries, refuses
// CHAOS/TXT/ANY/PTR queries locally over both UDP/53 and TCP/53 with
// zero upstream sockets, and refuses non-Resolver TCP/53 and all TCP/853.
func TestCarrierSanitizesNameQueriesAndRefusesForbiddenTypes(t *testing.T) {
	r := ready(t)
	var seenMu sync.Mutex
	var seenReqs []dnsmessage.Message
	r.mu.Lock()
	r.answer = serveDNSStub(func(req dnsmessage.Message) {
		seenMu.Lock()
		seenReqs = append(seenReqs, req)
		seenMu.Unlock()
	})
	r.mu.Unlock()

	to := netip.AddrPortFrom(resolver, 53)
	// Allowed query carrying EDNS0 OPT: stripped before reaching Resolver.
	edns := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 4096},
		Body:   &dnsmessage.OPTResource{Options: []dnsmessage.Option{{Code: 8, Data: []byte{0, 1, 24, 0, 198, 51, 101}}}},
	}
	conn, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	conn.Write(dnsQueryPacket(t, 0x3333, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET, edns))
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	conn.Close()
	if err != nil {
		t.Fatalf("allowed query with EDNS0 failed: %v", err)
	}
	var reply dnsmessage.Message
	if err := reply.Unpack(buf[:n]); err != nil || reply.ID != 0x3333 || len(reply.Answers) != 1 {
		t.Fatalf("allowed query reply = %+v (%v)", reply, err)
	}
	seenMu.Lock()
	if len(seenReqs) != 1 || len(seenReqs[0].Additionals) != 0 {
		t.Errorf("upstream request kept client additionals: %+v", seenReqs)
	}
	seenMu.Unlock()

	// Disallowed queries over UDP/53 return REFUSED with zero upstream dials.
	dialsBefore := r.dialCount()
	forbidden := [][]byte{
		dnsQueryPacket(t, 0x4401, "id.server.", dnsmessage.TypeTXT, dnsmessage.ClassCHAOS),
		dnsQueryPacket(t, 0x4402, "o-o.myaddr.l.google.com.", dnsmessage.TypeTXT, dnsmessage.ClassINET),
		dnsQueryPacket(t, 0x4403, "example.com.", dnsmessage.TypeALL, dnsmessage.ClassINET),
		dnsQueryPacket(t, 0x4404, "1.1.1.1.in-addr.arpa.", dnsmessage.TypePTR, dnsmessage.ClassINET),
	}
	for _, raw := range forbidden {
		u, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: 53}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		u.Write(raw)
		u.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := u.Read(buf)
		u.Close()
		var parsed dnsmessage.Message
		if err != nil || parsed.Unpack(buf[:n]) != nil || parsed.RCode != dnsmessage.RCodeRefused {
			t.Errorf("forbidden UDP query returned %+v (%v), want REFUSED", parsed, err)
		}
	}
	if r.dialCount() != dialsBefore {
		t.Errorf("forbidden UDP queries made %d upstream sockets, want 0", r.dialCount()-dialsBefore)
	}

	// Disallowed query over TCP/53 to Resolver also returns REFUSED with zero upstream dials.
	tc, err := r.connect(to, 2*time.Second)
	if err != nil {
		t.Fatalf("TCP/53 to resolver: %v", err)
	}
	chaos := dnsQueryPacket(t, 0x5501, "id.server.", dnsmessage.TypeTXT, dnsmessage.ClassCHAOS)
	framed := make([]byte, 2+len(chaos))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(chaos)))
	copy(framed[2:], chaos)
	tc.Write(framed)
	tc.SetReadDeadline(time.Now().Add(2 * time.Second))
	var rhdr [2]byte
	if _, err := io.ReadFull(tc, rhdr[:]); err != nil {
		t.Fatalf("TCP/53 REFUSED header: %v", err)
	}
	rbody := make([]byte, int(binary.BigEndian.Uint16(rhdr[:])))
	if _, err := io.ReadFull(tc, rbody); err != nil {
		t.Fatalf("TCP/53 REFUSED body: %v", err)
	}
	tc.Close()
	var tcpParsed dnsmessage.Message
	if err := tcpParsed.Unpack(rbody); err != nil || tcpParsed.ID != 0x5501 || tcpParsed.RCode != dnsmessage.RCodeRefused {
		t.Errorf("TCP/53 CHAOS reply = %+v (%v), want REFUSED", tcpParsed, err)
	}
	if r.dialCount() != dialsBefore {
		t.Errorf("forbidden TCP/53 query made %d upstream sockets, want 0", r.dialCount()-dialsBefore)
	}

	// Non-Resolver TCP/53 and all TCP/853 (DoT) are refused silently.
	for _, dst := range []string{"8.8.8.8:53", "1.1.1.1:853", "8.8.8.8:853"} {
		if _, err := r.connect(netip.MustParseAddrPort(dst), silence); !heardNothing(err) {
			t.Errorf("TCP to %s returned %v, want silence", dst, err)
		}
	}
	if r.dialCount() != dialsBefore {
		t.Errorf("blocked TCP/53 and TCP/853 made %d upstream sockets, want 0", r.dialCount()-dialsBefore)
	}
}

// Probe Source Ports (61000..61999) may only dial port 443 or Resolver:53;
// forged connections from a Probe Source Port to any other port are refused.
func TestProbeSourcePortsReachOnly443AndResolver53(t *testing.T) {
	r := ready(t)
	r.serve()
	r.acknowledge(false) // locked: only probes pass

	if conn, err := r.probe(farEnd, 2*time.Second); err != nil {
		t.Fatalf("probe to 443 failed while locked: %v", err)
	} else {
		conn.Close()
	}
	dialsBefore := r.dialCount()
	for _, dst := range []string{"198.51.101.20:80", "198.51.101.20:22", "8.8.8.8:53", "1.1.1.1:853"} {
		if _, err := r.probe(netip.MustParseAddrPort(dst), silence); !heardNothing(err) {
			t.Errorf("probe source port to %s returned %v, want silence", dst, err)
		}
	}
	if r.dialCount() != dialsBefore {
		t.Errorf("forbidden probe destinations made %d sockets, want 0", r.dialCount()-dialsBefore)
	}
}

// A hard lock coalesced with a subsequent reopen (Open=true with higher
// Locks) still resets pre-lock flows at the Carrier.
func TestLockCounterResetsFlowsEvenWhenCoalescedWithReopen(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	conn, err := r.connect(farEnd, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	<-accepted

	report := r.lastReport()
	r.c.judge(sandbox.CarrierJudgement{
		Open:            true,
		LeaseFor:        sandbox.LeaseDuration,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
		Locks:           1,
	})
	expectReset(t, conn, "Locks advanced from 0 to 1 on a coalesced reopen")
}

// An in-place IPv4 address change on the Interface in use triggers a new
// InterfaceChange and resets flows, and an Addrs() read failure on a
// preferred Up Interface fails closed instead of falling back.
func TestInPlaceInterfaceAddressChangeAndAddrErrorFailClosed(t *testing.T) {
	r := ready(t)
	accepted := r.serve()
	conn, err := r.connect(farEnd, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	<-accepted

	// Same name and index (20), different IPv4 address -> InterfaceChange advances.
	changed := tunnel(20)
	changed.Addrs = []netip.Addr{netip.MustParseAddr("198.18.0.99")}
	r.set(changed, ethernet())
	if got := r.lastReport(); got != (sandbox.CarrierReport{Interface: "utun9", InterfaceChange: 2}) {
		t.Fatalf("after in-place IPv4 address change Carrier reported %+v", got)
	}
	expectReset(t, conn, "Interface IPv4 address changed in place")

	// AddrErr on preferred Up Interface (utun9) fails closed instead of falling back to en0.
	broken := seenInterface{Name: "utun9", Index: 20, Up: true, AddrErr: true}
	r.set(broken, ethernet())
	if got := r.lastReport(); got.Interface != "" {
		t.Errorf("with AddrErr on utun9, Carrier fell back to %q instead of failing closed", got.Interface)
	}
}

// Per-interface static exits and on-link LAN subnets are enforced only
// while that Interface is the Interface in use (preventing cross-interface
// destination oracles), while the current live ExitAddress and this Mac's
// own interface addresses remain blocked.
func TestInterfaceInUseExitsAndOnLinkSubnetsAreBlocked(t *testing.T) {
	lanHost := seenInterface{
		Name:    "en0",
		Index:   5,
		Up:      true,
		Addrs:   []netip.Addr{netip.MustParseAddr("192.0.3.7")},
		Subnets: []netip.Prefix{netip.MustParsePrefix("192.0.3.0/24")},
	}
	r := newRigOf(t, sandbox.CarrierConfig{
		AllowedInterfaces: []string{"utun9", "en0"},
		Resolver:          resolver.String(),
		InterfaceExits: map[string][]string{
			"utun9": {"203.0.114.10"},
			"en0":   {"203.0.114.20"},
		},
	}, tunnel(20), lanHost)
	r.look()
	report := r.lastReport()
	r.c.judge(sandbox.CarrierJudgement{
		Open:            true,
		LeaseFor:        sandbox.LeaseDuration,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
		ExitAddress:     "203.0.114.30",
	})
	r.serve()

	// Blocked while utun9 is the Interface in use: utun9's static exit,
	// utun9's dynamic liveExit, and this Mac's own interface address on en0.
	for what, dst := range map[string]string{
		"Interface in use static exit": "203.0.114.10:443",
		"dynamic live exit":            "203.0.114.30:443",
		"this Mac's own address":       "192.0.3.7:443",
	} {
		if _, err := r.connect(netip.MustParseAddrPort(dst), silence); !heardNothing(err) {
			t.Errorf("%s (%s): got %v, want silence", what, dst, err)
		}
		if len(r.dialsTo(dst)) != 0 {
			t.Errorf("%s (%s): dialed upstream", what, dst)
		}
	}
	// Not blocked while utun9 is the Interface in use: en0's static exit
	// and en0's on-link public LAN neighbor (avoiding cross-interface oracles).
	for what, dst := range map[string]string{
		"unused Interface static exit":       "203.0.114.20:443",
		"unused Interface on-link neighbor":  "192.0.3.99:443",
	} {
		if conn, err := r.connect(netip.MustParseAddrPort(dst), 2*time.Second); err != nil {
			t.Errorf("%s (%s) was blocked while utun9 was the Interface in use: %v", what, dst, err)
		} else {
			conn.Close()
		}
	}

	// Switch Interface in use to en0: en0's static exit and en0's on-link
	// public LAN neighbor are now blocked, while utun9's static exit is not.
	r.set(lanHost)
	report = r.lastReport()
	r.c.judge(sandbox.CarrierJudgement{
		Open:            true,
		LeaseFor:        sandbox.LeaseDuration,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
		ExitAddress:     "203.0.114.40",
	})
	for what, dst := range map[string]string{
		"en0 static exit":      "203.0.114.20:443",
		"en0 dynamic exit":     "203.0.114.40:443",
		"en0 on-link neighbor": "192.0.3.99:443",
	} {
		if _, err := r.connect(netip.MustParseAddrPort(dst), silence); !heardNothing(err) {
			t.Errorf("on en0, %s (%s): got %v, want silence", what, dst, err)
		}
	}
	if conn, err := r.connect(netip.MustParseAddrPort("203.0.114.10:443"), 2*time.Second); err != nil {
		t.Errorf("utun9 static exit 203.0.114.10 was blocked while en0 was the Interface in use: %v", err)
	} else {
		conn.Close()
	}

	// A locked judgement naming a mismatched IPv4 exit address (such as this
	// Mac's physical exit address during a transient mismatch) must never
	// poison liveExit, even if the gate subsequently reopens on an IPv6 exit.
	r.c.judge(sandbox.CarrierJudgement{
		Open:            false,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
		Locks:           1,
		ExitAddress:     "198.51.101.77",
	})
	r.c.judge(sandbox.CarrierJudgement{
		Open:            true,
		LeaseFor:        sandbox.LeaseDuration,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
		Locks:           1,
		ExitAddress:     "2606:4700:4700::1111",
	})
	if conn, err := r.connect(netip.MustParseAddrPort("198.51.101.77:443"), 2*time.Second); err != nil {
		t.Errorf("mismatched exit address 198.51.101.77 poisoned liveExit after reopen: %v", err)
	} else {
		conn.Close()
	}
}

// Concurrent UDP DNS queries sharing a single flow each keep their own
// dial cancellation handle so finishing one query never strips Hold
// cancellation from a sibling in-flight query.
func TestConcurrentUDPDNSQueriesCancelOnHold(t *testing.T) {
	r := ready(t)
	var mu sync.Mutex
	calls := 0
	secondStarted := make(chan context.Context, 1)
	fastDNS := serveDNSStub(nil)
	r.mu.Lock()
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		mu.Lock()
		calls++
		n := calls
		mu.Unlock()
		if n == 1 {
			return fastDNS(ctx, d)
		}
		secondStarted <- ctx
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r.mu.Unlock()

	to := netip.AddrPortFrom(resolver, 53)
	dual, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer dual.Close()
	dual.Write(dnsQueryPacket(t, 0x6001, "example.com.", dnsmessage.TypeA, dnsmessage.ClassINET))
	dual.Write(dnsQueryPacket(t, 0x6002, "example.com.", dnsmessage.TypeAAAA, dnsmessage.ClassINET))

	// Wait for the fast query's reply (calling its stopDial) and for the
	// second query's dial to be active.
	dual.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	if _, err := dual.Read(buf); err != nil {
		t.Fatalf("first UDP DNS reply failed: %v", err)
	}
	var secondCtx context.Context
	select {
	case secondCtx = <-secondStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("second concurrent UDP DNS query never dialed")
	}

	r.hold()
	select {
	case <-secondCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("sibling UDP DNS query was not canceled on Hold after first query finished")
	}
}

// A Suspend judgement tears down flows parked in awaitLease (even when
// the Carrier was already closed) and refuses new sandbox and probe
// admissions until Suspend is cleared.
func TestSuspendResetsParkedFlowsAndBlocksAdmission(t *testing.T) {
	r := ready(t)
	r.serve()
	r.acknowledge(false) // closed, not held

	// Park a flow in awaitLease while the gate is closed.
	parkedErr := make(chan error, 1)
	go func() {
		_, err := r.connect(farEnd, 5*time.Second)
		parkedErr <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		r.c.mu.Lock()
		n := len(r.c.flows)
		r.c.mu.Unlock()
		if n > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("parked flow was never admitted")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Send Suspend=true while c.open is already false: parked flow must be
	// cleared immediately.
	r.c.judge(sandbox.CarrierJudgement{Open: false, Held: false, Suspend: true, Ack: 1})
	r.c.mu.Lock()
	left := len(r.c.flows)
	r.c.mu.Unlock()
	if left != 0 {
		t.Fatalf("after Suspend judgement, %d flows remained in c.flows, want 0", left)
	}

	// Neither probes nor sandbox connections are admitted while suspended.
	if conn, err := r.probe(farEnd, silence); err == nil {
		conn.Close()
		t.Fatal("probe was admitted while Carrier was suspended")
	}

	// Clearing Suspend lets probes pass again.
	report := r.lastReport()
	r.c.judge(sandbox.CarrierJudgement{Open: false, Held: false, Suspend: false, Interface: report.Interface, InterfaceChange: report.InterfaceChange})
	if conn, err := r.probe(farEnd, 2*time.Second); err != nil {
		t.Fatalf("probe failed after Suspend cleared: %v", err)
	} else {
		conn.Close()
	}
}

// On an Interface configured for stand-in addresses, name queries try
// bound UDP port 53 first (so UDP-intercepting tunnels can synthesize
// 198.18.0.0/15 stand-in addresses) and fall back to bound TCP port 53
// on TC=1 truncation or UDP failure. Non-stand-in Interfaces continue
// to use bound TCP port 53 exclusively.
func TestStandInInterfaceQueriesUDPFirstAndFallsBackToTCP(t *testing.T) {
	r := newRigOf(t, sandbox.CarrierConfig{
		AllowedInterfaces: []string{"utun9", "en0"},
		StandInInterfaces: []string{"utun9"},
		Resolver:          resolver.String(),
	}, tunnel(20), ethernet())
	r.look()
	r.acknowledge(true)

	var (
		mu      sync.Mutex
		udpMode = "answer" // "answer", "truncated", "refuse", "silent"
	)
	r.mu.Lock()
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		mu.Lock()
		mode := udpMode
		mu.Unlock()
		if d.network == "udp4" {
			if mode == "refuse" {
				return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
			}
			near, far := net.Pipe()
			go func() {
				defer far.Close()
				buf := make([]byte, dnsBufferSize)
				if mode == "silent" {
					// Drain UDP attempts without answering until the Carrier closes the socket.
					for {
						if _, err := far.Read(buf); err != nil {
							return
						}
					}
				}
				n, err := far.Read(buf)
				if err != nil {
					return
				}
				var req dnsmessage.Message
				if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) != 1 {
					return
				}
				q := req.Questions[0]
				reply := dnsmessage.Message{
					Header: dnsmessage.Header{
						ID:                 req.ID,
						Response:           true,
						Truncated:          mode == "truncated",
						RecursionDesired:   true,
						RecursionAvailable: true,
					},
					Questions: []dnsmessage.Question{q},
				}
				if mode == "answer" {
					reply.Answers = []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: [4]byte{198, 18, 0, 77}},
					}}
				}
				packed, err := reply.Pack()
				if err != nil {
					return
				}
				_, _ = far.Write(packed)
			}()
			return near, nil
		}
		// TCP fallback returns a stand-in address too.
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			var hdr [2]byte
			if _, err := io.ReadFull(far, hdr[:]); err != nil {
				return
			}
			raw := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
			if _, err := io.ReadFull(far, raw); err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(raw); err != nil || len(req.Questions) != 1 {
				return
			}
			q := req.Questions[0]
			reply := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 req.ID,
					Response:           true,
					RecursionDesired:   true,
					RecursionAvailable: true,
				},
				Questions: []dnsmessage.Question{q},
				Answers: []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{198, 18, 0, 88}},
				}},
			}
			packed, err := reply.Pack()
			if err != nil {
				return
			}
			framed := make([]byte, 2+len(packed))
			binary.BigEndian.PutUint16(framed[:2], uint16(len(packed)))
			copy(framed[2:], packed)
			_, _ = far.Write(framed)
		}()
		return near, nil
	}
	r.mu.Unlock()

	ask := func(id uint16) [4]byte {
		t.Helper()
		to := netip.AddrPortFrom(resolver, 53)
		conn, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: 53}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.Write(dnsQueryPacket(t, id, "standin.example.com.", dnsmessage.TypeA, dnsmessage.ClassINET))
		conn.SetReadDeadline(time.Now().Add(4 * time.Second))
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("DNS query %#x failed: %v", id, err)
		}
		var parsed dnsmessage.Message
		if err := parsed.Unpack(buf[:n]); err != nil || parsed.ID != id || len(parsed.Answers) != 1 {
			t.Fatalf("DNS reply %#x = %+v (%v)", id, parsed, err)
		}
		return parsed.Answers[0].Body.(*dnsmessage.AResource).A
	}

	toStr := netip.AddrPortFrom(resolver, 53).String()

	// 1. Direct UDP stand-in answer uses udp4 alone.
	if got := ask(0x7001); got != [4]byte{198, 18, 0, 77} {
		t.Fatalf("UDP stand-in answer = %v, want 198.18.0.77", got)
	}
	if dials := r.dialsTo(toStr); len(dials) != 1 || dials[0] != (dialed{20, "udp4", toStr}) {
		t.Fatalf("stand-in UDP dials = %+v, want [udp4]", dials)
	}

	// 2. Truncated UDP reply falls back to TCP.
	mu.Lock()
	udpMode = "truncated"
	mu.Unlock()
	before := len(r.dialsTo(toStr))
	if got := ask(0x7002); got != [4]byte{198, 18, 0, 88} {
		t.Fatalf("truncated fallback answer = %v, want 198.18.0.88", got)
	}
	if dials := r.dialsTo(toStr)[before:]; len(dials) != 2 || dials[0].network != "udp4" || dials[1].network != "tcp4" {
		t.Fatalf("truncated fallback dials = %+v, want [udp4 tcp4]", dials)
	}

	// 3. Refused UDP falls back to TCP.
	mu.Lock()
	udpMode = "refuse"
	mu.Unlock()
	before = len(r.dialsTo(toStr))
	if got := ask(0x7003); got != [4]byte{198, 18, 0, 88} {
		t.Fatalf("refused UDP fallback answer = %v, want 198.18.0.88", got)
	}
	if dials := r.dialsTo(toStr)[before:]; len(dials) != 2 || dials[0].network != "udp4" || dials[1].network != "tcp4" {
		t.Fatalf("refused UDP fallback dials = %+v, want [udp4 tcp4]", dials)
	}

	// 4. Silently dropped UDP falls back to TCP well within the query budget.
	mu.Lock()
	udpMode = "silent"
	mu.Unlock()
	before = len(r.dialsTo(toStr))
	start := time.Now()
	if got := ask(0x7005); got != [4]byte{198, 18, 0, 88} {
		t.Fatalf("silent UDP fallback answer = %v, want 198.18.0.88", got)
	}
	if elapsed := time.Since(start); elapsed >= 4*time.Second {
		t.Fatalf("silent UDP fallback took %v, want < 4s", elapsed)
	}
	if dials := r.dialsTo(toStr)[before:]; len(dials) != 2 || dials[0].network != "udp4" || dials[1].network != "tcp4" {
		t.Fatalf("silent UDP fallback dials = %+v, want [udp4 tcp4]", dials)
	}

	// 5. Switching to non-stand-in en0 uses tcp4 exclusively.
	r.set(ethernet())
	r.acknowledge(true)
	r.mu.Lock()
	r.answer = serveDNSStub(nil)
	r.mu.Unlock()
	before = len(r.dialsTo(toStr))
	if got := ask(0x7004); got != [4]byte{203, 0, 114, 42} {
		t.Fatalf("non-stand-in answer = %v, want 203.0.114.42", got)
	}
	if dials := r.dialsTo(toStr)[before:]; len(dials) != 1 || dials[0] != (dialed{5, "tcp4", toStr}) {
		t.Fatalf("non-stand-in dials = %+v, want [tcp4 on en0]", dials)
	}
}

// An in-flight DNS query whose initial remaining lease is short survives
// a routine lease renewal instead of timing out at the stale initial
// remainder, while entering Hold still interrupts the query immediately.
func TestNameQuerySurvivesLeaseRenewalAndCancelsOnHold(t *testing.T) {
	r := ready(t)
	report := r.lastReport()
	r.c.judge(sandbox.CarrierJudgement{
		Open:            true,
		LeaseFor:        80 * time.Millisecond,
		Interface:       report.Interface,
		InterfaceChange: report.InterfaceChange,
	})

	started := make(chan struct{}, 2)
	release := make(chan struct{})
	base := serveDNSStub(nil)
	r.mu.Lock()
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		started <- struct{}{}
		select {
		case <-release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return base(ctx, d)
	}
	r.mu.Unlock()

	to := netip.AddrPortFrom(resolver, 53)
	conn, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.Write(dnsQueryPacket(t, 0x8001, "renew.example.com.", dnsmessage.TypeA, dnsmessage.ClassINET))

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("DNS query never dialed")
	}
	// Renew the lease before the initial 80ms remainder elapses, then
	// release the upstream reply past 80ms.
	time.Sleep(30 * time.Millisecond)
	r.pass(30 * time.Millisecond)
	r.acknowledge(true)
	time.Sleep(90 * time.Millisecond)
	close(release)

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("DNS query did not survive lease renewal: %v", err)
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(buf[:n]); err != nil || parsed.ID != 0x8001 || len(parsed.Answers) != 1 {
		t.Fatalf("unexpected reply after renewal: %+v (%v)", parsed, err)
	}

	// Entering Hold cancels an in-flight DNS query immediately.
	canceled := make(chan struct{}, 1)
	r.mu.Lock()
	r.answer = func(ctx context.Context, d dialed) (net.Conn, error) {
		started <- struct{}{}
		<-ctx.Done()
		canceled <- struct{}{}
		return nil, ctx.Err()
	}
	r.mu.Unlock()
	conn2, err := gonet.DialUDP(r.sandbox, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(to.Addr().As4()), Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	conn2.Write(dnsQueryPacket(t, 0x8002, "hold.example.com.", dnsmessage.TypeA, dnsmessage.ClassINET))
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("second DNS query never dialed")
	}
	r.hold()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("DNS query was not canceled promptly on Hold")
	}
}
