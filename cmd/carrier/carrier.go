//go:build darwin

package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"zeolite/internal/sandbox"
)

// What one sandbox may hold of the Carrier at once. Beyond them a new
// connection hears nothing, as one the Carrier refuses does.
const (
	// maxFlows is how many sandbox connections and name queries are
	// carried, or being made, at once.
	maxFlows = 1024
	// maxProbeFlows is a separate bounded quota for the gatekeeper's
	// probes, so sandbox flows cannot starve probes while forged Probe
	// Source Ports remain bounded.
	maxProbeFlows = 128
	// maxQueued is how many packets wait for the Packet stream.
	maxQueued = 4096
	// bufferSize and maxBufferSize are how much one connection holds
	// each way: at first, and at most.
	bufferSize    = 32 << 10
	maxBufferSize = 128 << 10
	// writeChunk bounds one sandbox-to-far-end write so little is ever
	// in flight across a Hold boundary; readChunk bounds far-end reads.
	writeChunk = 8 << 10
	readChunk  = 32 << 10
	// dnsBufferSize bounds one DNS message payload, and
	// maxUDPQueriesPerFlow bounds concurrent queries on one UDP socket.
	dnsBufferSize        = 4 << 10
	maxUDPQueriesPerFlow = 4
	maxUDPReplyBytes     = 512
	// queryIdle is how long an unanswered name query's socket waits.
	queryIdle = 10 * time.Second
	// dnsRetryAfter is how long an upstream UDP name query waits before
	// retrying once on an Interface that answers with stand-in addresses,
	// and standInUDPTimeout bounds the whole UDP phase before falling
	// back to TCP on silent UDP drops.
	dnsRetryAfter     = time.Second
	standInUDPTimeout = 2 * time.Second
	// queryAnsweredIdle is the brief grace window a DNS socket stays
	// open after all in-flight queries on it have been answered, so
	// back-to-back A and AAAA lookups sharing one UDP socket (glibc)
	// receive both replies while answered flows still end promptly.
	queryAnsweredIdle = 50 * time.Millisecond
)

// lookEvery is how often the Carrier looks at this Mac's interfaces, and
// proceedMargin how long past the lease's duration it waits for the
// gatekeeper to acknowledge a change before it takes the Interface into
// use all the same: the lease kept under the one before has run out by
// then, whatever became of the gatekeeper's word.
const (
	lookEvery     = 100 * time.Millisecond
	proceedMargin = time.Second
)

// flow is one connection or one name query's socket that the Carrier
// carries or is making.
type flow struct {
	ctx    context.Context
	cancel context.CancelFunc
	// probes is whether the flow is a probe's: it comes from one of the
	// Probe Source Ports, which the ruleset keeps for the gatekeeper. A
	// probe's flow waits for no lease: it is how the gate opens.
	probes bool
	// reset ends the flow at once, with a reset and not an orderly end.
	// interruptWrite wakes a non-probe writer blocked on out.Write when
	// the gate enters Hold. cancelDials cancels all in-flight non-probe
	// dials (including concurrent UDP DNS exchanges sharing one flow)
	// when the gate enters Hold or the flow ends.
	mu             sync.Mutex
	reset          func()
	interruptWrite func()
	cancelDials    map[uint64]context.CancelFunc
	nextDial       uint64
}

func (f *flow) end() {
	f.cancel()
	f.mu.Lock()
	reset := f.reset
	dials := make([]context.CancelFunc, 0, len(f.cancelDials))
	for _, fn := range f.cancelDials {
		dials = append(dials, fn)
	}
	f.cancelDials = nil
	f.mu.Unlock()
	for _, fn := range dials {
		fn()
	}
	if reset != nil {
		reset()
	}
}

func (f *flow) pauseOutbound() {
	if f.probes {
		return
	}
	f.mu.Lock()
	wake := f.interruptWrite
	dials := make([]context.CancelFunc, 0, len(f.cancelDials))
	for _, fn := range f.cancelDials {
		dials = append(dials, fn)
	}
	f.mu.Unlock()
	for _, fn := range dials {
		fn()
	}
	if wake != nil {
		wake()
	}
}

// carrier carries one sandbox's traffic: it ends the sandbox's
// connections in a network stack of its own and makes each again on a
// socket bound to the Interface in use.
type carrier struct {
	allowed  []string
	resolver netip.Addr
	// exits are static addresses refused on every Interface.
	exits map[netip.Addr]bool
	// interfaceExits are static expected exit addresses scoped to each
	// Allowed Interface so inactive Interfaces never create a destination
	// oracle.
	interfaceExits map[string]map[netip.Addr]bool
	// standIns names the Allowed Interfaces where names are answered
	// with stand-in addresses: those are carried to by such an Interface
	// in use, and by no other.
	standIns map[string]bool
	// maxFlows is how many sandbox flows the sandbox may have at once,
	// and maxProbeFlows the separate cap for probe flows.
	maxFlows      int
	maxProbeFlows int

	// look reads this Mac's interfaces, dialBound makes a bound socket,
	// and report tells the app the Interface in use. Tests put their own
	// in their place.
	look      func() []seenInterface
	dialBound func(ctx context.Context, index int, network, address string) (net.Conn, error)
	report    func(sandbox.CarrierReport)

	mu sync.Mutex
	// first is the first Allowed Interface that can be used, as last
	// looked at, change the count of its changes, and changed when it
	// last changed.
	first   chosen
	change  uint64
	changed time.Time
	// inUse is the Interface in use: first, once the gatekeeper has
	// acknowledged the change that made it so (or once LeaseDuration +
	// proceedMargin has passed with no word from the gatekeeper), and
	// nothing until then.
	inUse chosen
	// open is whether the gate was last judged open, under this
	// Interface in use, openUntil / openWallUntil until when the lease
	// runs by the monotonic and wall clocks; held whether it was judged
	// locked with a Hold that lasts, and judged when.
	open          bool
	openUntil     time.Time
	openWallUntil time.Time
	held          bool
	suspended     bool
	judged        time.Time
	// judgedOnce and locks track the gatekeeper's monotonic hard-lock
	// counter so a lock coalesced with a subsequent reopen still cuts
	// pre-lock flows.
	judgedOnce bool
	locks      uint64
	// liveExit and physicalExits are the measured exit address and this
	// Mac's physical exit addresses reported by current judgements.
	liveExit      netip.Addr
	physicalExits map[netip.Addr]bool
	// told is closed when the gate is judged again: what waits for an
	// open gate then looks once more.
	told chan struct{}
	now  func() time.Time
	// own are this Mac's own addresses, and onLink its directly-attached
	// LAN subnets, as last looked at.
	own          map[netip.Addr]bool
	onLink       []netip.Prefix
	flows        map[*flow]struct{}
	sandboxFlows int
	probeFlows   int

	// What was carried, and what was not.
	carriedFlows, refusedFlows, droppedPackets atomic.Int64
}

func newCarrier(cfg sandbox.CarrierConfig) (*carrier, error) {
	resolver, err := sandbox.ParsePublicIPv4(cfg.Resolver)
	if err != nil {
		return nil, errors.New("the resolver is not a public IPv4 address")
	}
	if len(cfg.AllowedInterfaces) == 0 {
		return nil, errors.New("no Interface is allowed")
	}
	c := &carrier{
		allowed:        cfg.AllowedInterfaces,
		resolver:       resolver,
		exits:          map[netip.Addr]bool{},
		interfaceExits: map[string]map[netip.Addr]bool{},
		standIns:       map[string]bool{},
		maxFlows:       maxFlows,
		maxProbeFlows:  maxProbeFlows,
		look:           lookAtInterfaces,
		dialBound:      dialBound,
		report:         func(sandbox.CarrierReport) {},
		flows:          map[*flow]struct{}{},
		told:           make(chan struct{}),
		now:            time.Now,
	}
	for _, exit := range cfg.ExpectedExitAddresses {
		addr, err := sandbox.ParsePublicIPv4(exit)
		if err != nil {
			return nil, errors.New("an expected exit address is not a public IPv4 address")
		}
		c.exits[addr] = true
	}
	for name, addrs := range cfg.InterfaceExits {
		if !slices.Contains(cfg.AllowedInterfaces, name) {
			return nil, errors.New("an Interface that is not allowed has expected exit addresses")
		}
		set := map[netip.Addr]bool{}
		for _, exit := range addrs {
			addr, err := sandbox.ParsePublicIPv4(exit)
			if err != nil {
				return nil, errors.New("an expected exit address is not a public IPv4 address")
			}
			set[addr] = true
		}
		c.interfaceExits[name] = set
	}
	for _, name := range cfg.StandInInterfaces {
		if !slices.Contains(cfg.AllowedInterfaces, name) {
			return nil, errors.New("an Interface that is not allowed is said to answer names with stand-in addresses")
		}
		c.standIns[name] = true
	}
	return c, nil
}

// takeFlows empties the set of flows and returns what it held. The
// caller ends them, once it holds no lock.
func (c *carrier) takeFlows() []*flow {
	taken := make([]*flow, 0, len(c.flows))
	for f := range c.flows {
		taken = append(taken, f)
	}
	c.flows = map[*flow]struct{}{}
	c.sandboxFlows = 0
	c.probeFlows = 0
	return taken
}

// snapshotFlows copies the current set of flows under c.mu.
func (c *carrier) snapshotFlowsLocked() []*flow {
	list := make([]*flow, 0, len(c.flows))
	for f := range c.flows {
		list = append(list, f)
	}
	return list
}

func endAll(flows []*flow) {
	for _, f := range flows {
		f.end()
	}
}

func pauseAllOutbound(flows []*flow) {
	for _, f := range flows {
		f.pauseOutbound()
	}
}

// expiredSince reports whether more than limit has elapsed since then
// by either the monotonic clock or the wall clock (Round(0)), treating
// a backward wall-clock step as expired (fail closed).
func expiredSince(now, then time.Time, limit time.Duration) bool {
	mono := now.Sub(then)
	wall := now.Round(0).Sub(then.Round(0))
	return mono > limit || wall > limit || wall < 0
}

// leaseRemainingLocked returns how long the Carrier's current open
// lease has left to run, consulting both monotonic and wall clocks so a
// Mac sleep or backward wall-clock step expires the lease immediately.
func (c *carrier) leaseRemainingLocked(now time.Time) time.Duration {
	if !c.open {
		return 0
	}
	if now.Round(0).Sub(c.judged.Round(0)) < 0 {
		return 0
	}
	monoRem := c.openUntil.Sub(now)
	wallRem := c.openWallUntil.Sub(now.Round(0))
	rem := min(monoRem, wallRem)
	if rem <= 0 {
		return 0
	}
	return rem
}

// lookNow looks at this Mac's interfaces once using caller-supplied now
// (for deterministic fake-clock tests). Production code uses lookOnce,
// which reads c.now() inside c.mu so a concurrent judge cannot advance
// c.judged ahead of now.
func (c *carrier) lookNow(now time.Time) {
	seen := c.look()
	first := choose(c.allowed, seen)
	c.mu.Lock()
	ended, report := c.applyLookLocked(seen, first, now)
	c.mu.Unlock()
	endAll(ended)
	if report != nil {
		c.report(*report)
	}
}

// lookOnce looks at this Mac's interfaces outside c.mu, then reads
// c.now() strictly inside c.mu so concurrent judgements never make now
// appear earlier than c.judged.
func (c *carrier) lookOnce() {
	seen := c.look()
	first := choose(c.allowed, seen)
	c.mu.Lock()
	ended, report := c.applyLookLocked(seen, first, c.now())
	c.mu.Unlock()
	endAll(ended)
	if report != nil {
		c.report(*report)
	}
}

func (c *carrier) applyLookLocked(seen []seenInterface, first chosen, now time.Time) ([]*flow, *sandbox.CarrierReport) {
	c.own = ownAddresses(seen)
	c.onLink = onLinkSubnets(seen)
	var ended []*flow
	var report *sandbox.CarrierReport
	switch {
	case first != c.first:
		c.first, c.inUse, c.changed = first, chosen{}, now
		c.change++
		c.open, c.held, c.openUntil, c.openWallUntil = false, false, time.Time{}, time.Time{}
		c.liveExit, c.physicalExits = netip.Addr{}, nil
		ended = c.takeFlows()
		report = &sandbox.CarrierReport{Interface: first.name, InterfaceChange: c.change}
	case c.inUse != c.first && now.Sub(c.changed) > sandbox.LeaseDuration+proceedMargin:
		// No word of the gatekeeper's: the old lease has run out by now.
		c.inUse = c.first
	}
	// A gate nobody has judged for as long as a lease lasts (by either
	// monotonic or wall clock) is not open, and holds nothing: what the
	// Carrier holds for the sandbox must not leave.
	if (c.open || c.held) && expiredSince(now, c.judged, sandbox.LeaseDuration) {
		c.open, c.held, c.openUntil, c.openWallUntil = false, false, time.Time{}, time.Time{}
		ended = append(ended, c.takeFlows()...)
	}
	return ended, report
}

// watch looks at this Mac's interfaces until ctx ends.
func (c *carrier) watch(ctx context.Context) {
	ticker := time.NewTicker(lookEvery)
	defer ticker.Stop()
	for {
		c.lookOnce()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// judge takes what the gatekeeper last said. A judgement that names the
// change the Carrier reported takes the Interface into use. A gate that
// is neither open nor held ends every flow: bytes the Carrier already
// holds would otherwise leave after the lock. One that is locked with a
// Hold that lasts ends none: the flows are kept, any blocked outbound
// writes and in-flight non-probe dials are interrupted at once, and
// what the sandbox sends on them waits, until a judgement says the gate
// is open again or says neither.
//
// An open gate is open for as long as its lease had to run when the
// gatekeeper said so (clamped to LeaseDuration), counted from now: past
// that, with no judgement since, the Carrier knows of no lease.
// judge takes what the gatekeeper last said using caller-supplied now
// (for deterministic fake-clock tests). Production code uses judgeNow,
// which reads c.now() strictly inside c.mu.
func (c *carrier) judge(j sandbox.CarrierJudgement, now time.Time) {
	c.mu.Lock()
	ended, paused := c.applyJudgeLocked(j, now)
	c.mu.Unlock()
	endAll(ended)
	pauseAllOutbound(paused)
}

// judgeNow takes what the gatekeeper last said, reading c.now()
// strictly inside c.mu so c.judged is always ordered with lookOnce and
// leaseState.
func (c *carrier) judgeNow(j sandbox.CarrierJudgement) {
	c.mu.Lock()
	ended, paused := c.applyJudgeLocked(j, c.now())
	c.mu.Unlock()
	endAll(ended)
	pauseAllOutbound(paused)
}

func (c *carrier) applyJudgeLocked(j sandbox.CarrierJudgement, now time.Time) (ended, paused []*flow) {
	current := j.InterfaceChange == c.change && j.Interface == c.first.name
	if current && c.first != (chosen{}) {
		c.inUse = c.first
	}
	revoked := c.judgedOnce && j.Locks > c.locks
	c.judgedOnce = true
	if j.Locks > c.locks {
		c.locks = j.Locks
	}
	if current {
		if addr, err := sandbox.ParsePublicIPv4(j.ExitAddress); err == nil {
			c.liveExit = addr
		} else if j.ExitAddress == "" {
			c.liveExit = netip.Addr{}
		}
		if len(j.PhysicalExitAddresses) > 0 {
			phys := make(map[netip.Addr]bool, len(j.PhysicalExitAddresses))
			for _, s := range j.PhysicalExitAddresses {
				if addr, err := sandbox.ParsePublicIPv4(s); err == nil {
					phys[addr] = true
				}
			}
			c.physicalExits = phys
		} else {
			c.physicalExits = nil
		}
	}
	was := c.open || c.held
	c.suspended = j.Suspend
	c.open, c.openUntil, c.openWallUntil = j.Open && current && !c.suspended, time.Time{}, time.Time{}
	if c.open {
		leaseFor := j.LeaseFor
		if leaseFor < 0 {
			leaseFor = 0
		}
		if leaseFor > sandbox.LeaseDuration {
			leaseFor = sandbox.LeaseDuration
		}
		c.openUntil = now.Add(leaseFor)
		c.openWallUntil = now.Round(0).Add(leaseFor)
	}
	c.held = j.Held && current && !c.open && !c.suspended
	c.judged = now
	if c.suspended || (j.Ack != 0 && !c.open && !c.held) || revoked || (was && !c.open && !c.held) {
		ended = c.takeFlows()
	} else if !c.open && c.held {
		paused = c.snapshotFlowsLocked()
	}
	close(c.told)
	c.told = make(chan struct{})
	return ended, paused
}

// leaves is whether what the sandbox sends on a flow may leave this Mac
// now: the flow is a probe's, or the gate was judged open by a lease
// that still runs. Nothing of the sandbox's own leaves otherwise,
// whatever the ruleset let through to the Carrier: under a Hold that is
// what belongs to the connections the sandbox has.
func (c *carrier) leaves(f *flow) bool {
	leaves, _, _ := c.leaseState(f)
	return leaves
}

// leaseState returns whether f may leave now, how much lease remains
// (zero for probes, which need no lease), and the channel closed on the
// next judgement.
func (c *carrier) leaseState(f *flow) (bool, time.Duration, <-chan struct{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.suspended {
		return false, 0, c.told
	}
	if f.probes {
		return true, 0, c.told
	}
	rem := c.leaseRemainingLocked(c.now())
	return rem > 0, rem, c.told
}

// proceed waits until what the sandbox sends on a flow may leave: for
// the next judgement that says the gate is open. It fails when ctx ends
// first, as it does when the flow is ended.
func (c *carrier) proceed(ctx context.Context, f *flow) error {
	_, _, err := c.proceedWithLease(ctx, f)
	return err
}

// proceedWithLease waits until f may leave, returning the remaining
// lease duration (for non-probe flows) and the judgement-change channel
// observed at that check.
func (c *carrier) proceedWithLease(ctx context.Context, f *flow) (time.Duration, <-chan struct{}, error) {
	for {
		leaves, rem, told := c.leaseState(f)
		if leaves {
			return rem, told, nil
		}
		select {
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		case <-told:
		}
	}
}

// leaseDialContext returns a context for a non-probe TCP dial that is
// canceled immediately if the Carrier enters Hold or its open lease
// runs out without renewal.
func (c *carrier) leaseDialContext(f *flow) (context.Context, context.CancelFunc) {
	if f.probes {
		return f.ctx, func() {}
	}
	dialCtx, cancel := context.WithCancel(f.ctx)
	f.mu.Lock()
	f.nextDial++
	dialID := f.nextDial
	if f.cancelDials == nil {
		f.cancelDials = map[uint64]context.CancelFunc{}
	}
	f.cancelDials[dialID] = cancel
	f.mu.Unlock()

	var stopOnce sync.Once
	done := make(chan struct{})
	stop := func() {
		stopOnce.Do(func() {
			f.mu.Lock()
			delete(f.cancelDials, dialID)
			f.mu.Unlock()
			close(done)
			cancel()
		})
	}

	leaves, rem, told := c.leaseState(f)
	if !leaves {
		cancel()
		return dialCtx, stop
	}

	go func() {
		timer := time.NewTimer(rem)
		defer timer.Stop()
		for {
			select {
			case <-done:
				return
			case <-dialCtx.Done():
				return
			case <-told:
				var ok bool
				ok, rem, told = c.leaseState(f)
				if !ok {
					cancel()
					return
				}
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				timer.Reset(rem)
			case <-timer.C:
				var ok bool
				ok, rem, told = c.leaseState(f)
				if !ok {
					cancel()
					return
				}
				timer.Reset(rem)
			}
		}
	}()
	return dialCtx, stop
}

// admit makes room for one more flow, from a port of the sandbox's
// namespace, or says that there is none. Probes have their own bounded
// quota so sandbox traffic cannot starve the gatekeeper's probes.
func (c *carrier) admit(from uint16) (*flow, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.suspended {
		return nil, false
	}
	isProbe := sandbox.ProbeSourcePort(from)
	if isProbe {
		if c.probeFlows >= c.maxProbeFlows {
			return nil, false
		}
	} else {
		if c.sandboxFlows >= c.maxFlows {
			return nil, false
		}
	}
	f := &flow{probes: isProbe}
	f.ctx, f.cancel = context.WithCancel(context.Background())
	c.flows[f] = struct{}{}
	if isProbe {
		c.probeFlows++
	} else {
		c.sandboxFlows++
	}
	return f, true
}

func (c *carrier) forget(f *flow) {
	f.cancel()
	c.mu.Lock()
	if _, ok := c.flows[f]; ok {
		delete(c.flows, f)
		if f.probes {
			c.probeFlows--
		} else {
			c.sandboxFlows--
		}
	}
	c.mu.Unlock()
}

// copyFromSandbox moves bytes from the sandbox to out in small pieces.
// For non-probe flows, every piece is written with a write deadline
// derived from the remaining lease (relative to time.Now(), never raw
// openUntil), and any unwritten remainder waits in proceed across a
// Hold or lease renewal without resetting the flow on deadline exceeded.
// It reports whether an error came from reading the sandbox side (in).
func (c *carrier) copyFromSandbox(out net.Conn, in io.Reader, f *flow) (readErr bool, err error) {
	buf := make([]byte, writeChunk)
	for {
		n, rerr := in.Read(buf)
		pending := buf[:n]
		for len(pending) > 0 {
			if f.probes {
				wn, werr := out.Write(pending)
				pending = pending[wn:]
				if werr != nil {
					return false, werr
				}
				continue
			}
			rem, told, perr := c.proceedWithLease(f.ctx, f)
			if perr != nil {
				return false, perr
			}
			// Convert remaining lease duration relative to the OS clock
			// (fake-clock tests use a 1970 clock on real OS sockets).
			_ = out.SetWriteDeadline(time.Now().Add(rem))
			select {
			case <-told:
				// A judgement arrived right as we armed the deadline;
				// re-check before handing bytes to the kernel.
				continue
			default:
			}
			wn, werr := out.Write(pending)
			pending = pending[wn:]
			if werr != nil {
				if errors.Is(werr, os.ErrDeadlineExceeded) {
					continue
				}
				return false, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return false, nil
			}
			return true, rerr
		}
	}
}

// copyToSandbox moves bytes from the far end to the sandbox until the
// far end closes or either side fails.
func copyToSandbox(dst io.Writer, src io.Reader) error {
	buf := make([]byte, readChunk)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return werr
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

// handleTCP carries one connection of the sandbox's. The sandbox hears a
// reset only when the far end refused the connection. What the Carrier
// does not carry, and what fails on this Mac, is silence.
//
// A connection of the sandbox's own is made, and what the sandbox sends
// on it is sent on in small bounded writes, only while the Carrier knows
// of a lease: an in-flight dial or write is interrupted if the lease
// ends or a Hold begins, unwritten bytes and sandbox resets wait here
// until the gate opens again, and what the far end sends still arrives.
func (c *carrier) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
	isProbe := sandbox.ProbeSourcePort(id.RemotePort)
	isResolverDNS := dst.Addr() == c.resolver && dst.Port() == 53
	if isProbe {
		if dst.Port() != 443 && !isResolverDNS {
			c.refusedFlows.Add(1)
			r.Complete(false)
			return
		}
	} else {
		if dst.Port() == 853 || (dst.Port() == 53 && !isResolverDNS) {
			c.refusedFlows.Add(1)
			r.Complete(false)
			return
		}
	}
	f, ok := c.admit(id.RemotePort)
	if !ok {
		c.refusedFlows.Add(1)
		r.Complete(false)
		return
	}
	defer c.forget(f)
	if isResolverDNS {
		c.handleTCPNameQuery(r, f)
		return
	}
	if !c.awaitLease(f) {
		c.refusedFlows.Add(1)
		r.Complete(false)
		return
	}
	dialCtx, stopDial := c.leaseDialContext(f)
	out, err := c.connect(dialCtx, "tcp4", dst)
	stopDial()
	if err != nil {
		c.refusedFlows.Add(1)
		r.Complete(errors.Is(err, syscall.ECONNREFUSED))
		return
	}
	defer out.Close()
	if !c.leaves(f) {
		c.refusedFlows.Add(1)
		r.Complete(false)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(false)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	defer in.Close()
	var once sync.Once
	reset := func() {
		once.Do(func() {
			ep.Abort()
			if t, ok := out.(*net.TCPConn); ok {
				t.SetLinger(0)
			}
			out.Close()
		})
	}
	f.mu.Lock()
	f.reset = reset
	if !f.probes {
		f.interruptWrite = func() { _ = out.SetWriteDeadline(time.Unix(1, 0)) }
	}
	f.mu.Unlock()
	// The Interface in use may have changed, or the gate locked, while
	// the connection was made: it is then one of the flows that ended.
	if f.ctx.Err() != nil {
		reset()
		return
	}
	c.carriedFlows.Add(1)
	var sandboxAborted atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		fromIn, err := c.copyFromSandbox(out, in, f)
		if err != nil {
			if fromIn && f.ctx.Err() == nil && !c.leaves(f) {
				// Sandbox reset under Hold: abort the sandbox endpoint
				// locally, but hold the reset back from the far end
				// until the gate opens again (or locks).
				sandboxAborted.Store(true)
				ep.Abort()
				_ = c.proceed(f.ctx, f)
			}
			reset()
			return
		}
		// The end of what the sandbox sends is sent on as its bytes are.
		if c.proceed(f.ctx, f) != nil {
			reset()
			return
		}
		if t, ok := out.(interface{ CloseWrite() error }); ok {
			t.CloseWrite()
		}
	}()
	if copyToSandbox(in, out) != nil {
		if !sandboxAborted.Load() {
			reset()
		}
	} else {
		in.CloseWrite()
	}
	<-done
}

// awaitLease waits, before a flow's socket is made, until what the
// sandbox sends on it may leave, and no longer than a connection may
// take to be made: a flow that comes a moment before the Carrier is
// told that the gate is open is made then. With no Interface in use
// there is nothing to wait for.
func (c *carrier) awaitLease(f *flow) bool {
	c.mu.Lock()
	none := c.inUse == (chosen{}) || c.suspended
	c.mu.Unlock()
	if none {
		return false
	}
	ctx, cancel := context.WithTimeout(f.ctx, dialTimeout)
	defer cancel()
	return c.proceed(ctx, f) == nil
}

// exchangeNameQueryTCP carries one rebuilt DNS query over a bound TCP
// socket to the Resolver on the Interface in use.
func (c *carrier) exchangeNameQueryTCP(ctx context.Context, cleanQuery []byte) ([]byte, bool) {
	out, err := c.connect(ctx, "tcp4", netip.AddrPortFrom(c.resolver, 53))
	if err != nil {
		return nil, false
	}
	defer out.Close()
	deadline := time.Now().Add(queryIdle)
	if d, has := ctx.Deadline(); has && d.Before(deadline) {
		deadline = d
	}
	_ = out.SetDeadline(deadline)
	stopInterrupt := context.AfterFunc(ctx, func() { _ = out.SetDeadline(time.Unix(1, 0)) })
	defer stopInterrupt()
	if ctx.Err() != nil {
		return nil, false
	}

	framed := make([]byte, 2+len(cleanQuery))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(cleanQuery)))
	copy(framed[2:], cleanQuery)
	if _, err := out.Write(framed); err != nil {
		return nil, false
	}
	var hdr [2]byte
	if _, err := io.ReadFull(out, hdr[:]); err != nil {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n < 12 || n > dnsBufferSize {
		return nil, false
	}
	rawReply := make([]byte, n)
	if _, err := io.ReadFull(out, rawReply); err != nil {
		return nil, false
	}
	return rawReply, true
}

// exchangeNameQueryUDP carries one rebuilt DNS query over a bound UDP
// socket to the Resolver on an Interface where names are answered with
// stand-in addresses, retrying once on timeout and returning false
// immediately on truncation so the caller can fall back to TCP.
func (c *carrier) exchangeNameQueryUDP(ctx context.Context, cleanQuery []byte, meta sandbox.NameQuery, maxReplyBytes int) ([]byte, bool) {
	out, err := c.connect(ctx, "udp4", netip.AddrPortFrom(c.resolver, 53))
	if err != nil {
		return nil, false
	}
	defer out.Close()
	deadline := time.Now().Add(queryIdle)
	if d, has := ctx.Deadline(); has && d.Before(deadline) {
		deadline = d
	}
	_ = out.SetDeadline(deadline)
	stopInterrupt := context.AfterFunc(ctx, func() { _ = out.SetDeadline(time.Unix(1, 0)) })
	defer stopInterrupt()

	buf := make([]byte, dnsBufferSize)
	for attempt := range 2 {
		if ctx.Err() != nil {
			return nil, false
		}
		attemptDeadline := deadline
		if attempt == 0 {
			if retryAt := time.Now().Add(dnsRetryAfter); retryAt.Before(attemptDeadline) {
				attemptDeadline = retryAt
			}
		}
		_ = out.SetDeadline(attemptDeadline)
		if ctx.Err() != nil {
			return nil, false
		}
		if _, err := out.Write(cleanQuery); err != nil {
			return nil, false
		}
		for {
			n, err := out.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					return nil, false
				}
				if attempt == 0 && errors.Is(err, os.ErrDeadlineExceeded) && time.Now().Before(deadline) {
					break
				}
				return nil, false
			}
			if meta.TruncatedReply(buf[:n]) {
				return nil, false
			}
			if rebuilt, matched := sandbox.RebuildNameReply(meta, buf[:n], true, maxReplyBytes); matched {
				return rebuilt, true
			}
		}
	}
	return nil, false
}

// answerNameQuery validates one raw DNS query from the sandbox,
// refuses disallowed queries locally without dialing out, and carries
// allowed queries upstream over a bound socket to the Resolver on the
// Interface in use: TCP by default, or UDP first (falling back to TCP
// on truncation or transport failure) on Interfaces where names are
// answered with stand-in addresses.
func (c *carrier) answerNameQuery(f *flow, rawQuery []byte, maxReplyBytes int) ([]byte, bool) {
	cleanQuery, refusedReply, meta, valid := sandbox.PrepareNameQuery(rawQuery)
	if !valid {
		return nil, false
	}
	if !c.awaitLease(f) {
		return nil, false
	}
	if refusedReply != nil {
		return refusedReply, true
	}
	if !c.leaves(f) {
		return nil, false
	}
	c.mu.Lock()
	useName := c.inUse.name
	standIns := c.standIns[useName]
	c.mu.Unlock()
	if useName == "" {
		return nil, false
	}
	dialCtx, stopDial := c.leaseDialContext(f)
	defer stopDial()
	exCtx, cancelEx := context.WithTimeout(dialCtx, queryIdle)
	defer cancelEx()

	var (
		reply []byte
		ok    bool
	)
	if standIns {
		udpCtx, cancelUDP := context.WithTimeout(exCtx, standInUDPTimeout)
		reply, ok = c.exchangeNameQueryUDP(udpCtx, cleanQuery, meta, maxReplyBytes)
		cancelUDP()
		if !ok && exCtx.Err() == nil && c.leaves(f) {
			if rawReply, tcpOK := c.exchangeNameQueryTCP(exCtx, cleanQuery); tcpOK {
				reply, ok = sandbox.RebuildNameReply(meta, rawReply, true, maxReplyBytes)
			}
		}
	} else {
		if rawReply, tcpOK := c.exchangeNameQueryTCP(exCtx, cleanQuery); tcpOK {
			reply, ok = sandbox.RebuildNameReply(meta, rawReply, false, maxReplyBytes)
		}
	}
	if !ok {
		return nil, false
	}
	c.mu.Lock()
	sameUse := c.inUse.name == useName && c.standIns[c.inUse.name] == standIns
	c.mu.Unlock()
	if !sameUse || f.ctx.Err() != nil || !c.leaves(f) {
		return nil, false
	}
	return reply, true
}

// handleTCPNameQuery serves RFC 1035 TCP-framed name queries to the
// sandbox's Resolver through the same allowlist handler as UDP queries.
func (c *carrier) handleTCPNameQuery(r *tcp.ForwarderRequest, f *flow) {
	if !c.awaitLease(f) {
		c.refusedFlows.Add(1)
		r.Complete(false)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(false)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	defer in.Close()
	var once sync.Once
	reset := func() {
		once.Do(func() {
			ep.Abort()
			in.Close()
		})
	}
	f.mu.Lock()
	f.reset = reset
	f.mu.Unlock()
	if f.ctx.Err() != nil {
		reset()
		return
	}
	counted := false
	for {
		_ = in.SetReadDeadline(time.Now().Add(queryIdle))
		var hdr [2]byte
		if _, err := io.ReadFull(in, hdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n < 12 || n > dnsBufferSize {
			c.refusedFlows.Add(1)
			return
		}
		rawQuery := make([]byte, n)
		if _, err := io.ReadFull(in, rawQuery); err != nil {
			return
		}
		reply, ok := c.answerNameQuery(f, rawQuery, 0)
		if !ok {
			c.refusedFlows.Add(1)
			return
		}
		if !counted {
			c.carriedFlows.Add(1)
			counted = true
		}
		framed := make([]byte, 2+len(reply))
		binary.BigEndian.PutUint16(framed[:2], uint16(len(reply)))
		copy(framed[2:], reply)
		if _, err := in.Write(framed); err != nil {
			return
		}
	}
}

// handleUDP carries a name query: filter.go admits only UDP packets to
// the sandbox's resolver on port 53. Each datagram is validated against
// the allowlist and carried upstream over a bound TCP socket; once all
// in-flight queries on the socket have been answered, the flow ends
// promptly so answered queries do not hold slots or buffers.
func (c *carrier) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst := netip.AddrPortFrom(netip.AddrFrom4(id.LocalAddress.As4()), id.LocalPort)
	if dst.Addr() != c.resolver || dst.Port() != 53 {
		c.refusedFlows.Add(1)
		return false
	}
	f, ok := c.admit(id.RemotePort)
	if !ok {
		c.refusedFlows.Add(1)
		return false
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		c.forget(f)
		return false
	}
	in := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer c.forget(f)
		defer in.Close()
		var once sync.Once
		reset := func() { once.Do(func() { in.Close() }) }
		f.mu.Lock()
		f.reset = reset
		f.mu.Unlock()
		if f.ctx.Err() != nil {
			return
		}
		var (
			wg       sync.WaitGroup
			writeMu  sync.Mutex
			inFlight atomic.Int32
			answered atomic.Bool
			counted  atomic.Bool
			sem      = make(chan struct{}, maxUDPQueriesPerFlow)
		)
		defer wg.Wait()
		buf := make([]byte, dnsBufferSize)
		for {
			timeout := queryIdle
			if answered.Load() && inFlight.Load() == 0 {
				timeout = queryAnsweredIdle
			}
			_ = in.SetReadDeadline(time.Now().Add(timeout))
			n, err := in.Read(buf)
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) && inFlight.Load() > 0 {
					continue
				}
				return
			}
			pkt := append([]byte(nil), buf[:n]...)
			select {
			case sem <- struct{}{}:
			default:
				c.refusedFlows.Add(1)
				continue
			}
			inFlight.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() {
					<-sem
					if inFlight.Add(-1) == 0 && answered.Load() {
						_ = in.SetReadDeadline(time.Now().Add(queryAnsweredIdle))
					}
				}()
				reply, ok := c.answerNameQuery(f, pkt, maxUDPReplyBytes)
				if !ok {
					c.refusedFlows.Add(1)
					return
				}
				if counted.CompareAndSwap(false, true) {
					c.carriedFlows.Add(1)
				}
				writeMu.Lock()
				_, werr := in.Write(reply)
				writeMu.Unlock()
				if werr == nil {
					answered.Store(true)
				}
			}()
		}
	}()
	return true
}

// carry moves the sandbox's packets between its Packet stream and the
// network stack that ends its connections, until the stream ends or ctx
// does. Then every flow is reset.
func (c *carrier) carry(ctx context.Context, fromSandbox io.Reader, toSandbox io.Writer) error {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	defer s.Close()
	link := channel.New(maxQueued, sandbox.PacketMTU, "")
	if err := s.CreateNIC(1, link); err != nil {
		return errors.New(err.String())
	}
	// The stack's one interface takes a packet whatever address it is
	// for, and answers from that address: it stands in for every host
	// the sandbox talks to.
	s.SetPromiscuousMode(1, true)
	s.SetSpoofing(1, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &moderate)
	receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: bufferSize, Max: maxBufferSize}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &receive)
	send := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: bufferSize, Max: maxBufferSize}
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &send)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, bufferSize, maxFlows+maxProbeFlows, c.handleTCP).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, c.handleUDP).HandlePacket)

	ended := make(chan error, 2)
	// The Packet stream to the stack: only what the Carrier reads.
	go func() {
		r := bufio.NewReaderSize(fromSandbox, 1<<16)
		packet := make([]byte, sandbox.MaxPacket)
		for {
			n, err := sandbox.ReadPacket(r, packet)
			if err != nil {
				ended <- err
				return
			}
			if !carried(packet[:n], c.resolver) {
				c.droppedPackets.Add(1)
				continue
			}
			pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet[:n])})
			link.InjectInbound(header.IPv4ProtocolNumber, pkt)
			pkt.DecRef()
		}
	}()
	// The stack to the Packet stream. Packets that are waiting go out in
	// one write. It outlives ctx by a moment: the last resets still cross.
	pumping, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		w := bufio.NewWriterSize(toSandbox, 1<<16)
		var frame []byte
		for {
			pkt := link.ReadContext(pumping)
			if pkt == nil {
				return
			}
			view := pkt.ToView()
			pkt.DecRef()
			var err error
			frame, err = sandbox.AppendPacket(frame[:0], view.AsSlice())
			view.Release()
			if err != nil {
				continue
			}
			if _, err := w.Write(frame); err != nil {
				ended <- err
				return
			}
			if link.NumQueued() == 0 && w.Flush() != nil {
				ended <- io.ErrClosedPipe
				return
			}
		}
	}()

	var err error
	select {
	case <-ctx.Done():
	case err = <-ended:
	}
	// Nothing in the sandbox waits on a connection that nobody carries
	// any more.
	c.mu.Lock()
	open := c.takeFlows()
	c.mu.Unlock()
	endAll(open)
	time.Sleep(200 * time.Millisecond) // the resets cross the stream
	if err == io.EOF {
		err = nil
	}
	return err
}
