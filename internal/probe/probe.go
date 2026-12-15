// Package probe makes a probe's request: it asks a public endpoint what
// address it was called from. Whoever asks gives the socket option its
// sockets carry: the gatekeeper the mark its ruleset knows, the Host
// Watchdog the interface of this Mac they are bound to. Both ask the
// same way, so that what one reads can be held against what the other
// reads.
package probe

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"zeolite/internal/sandbox"
)

const (
	// Timeout bounds one probe, by its asker's context. An answer older
	// than a lease lasts says nothing of now, so nothing waits longer for
	// one; but a gate that keeps a Hold waits HoldTimeout, since a late
	// answer still says whether the connections it keeps may be kept.
	// HoldTimeout bounds every probe's total time, dial and TLS handshake,
	// and an ended or failed probe releases any dial or handshake still
	// under way.
	Timeout     = sandbox.LeaseDuration
	HoldTimeout = 10 * time.Second
	// bodyLimit is more than any address takes.
	bodyLimit = 64
	// lookupEvery is how often the addresses of a probe URL's name are
	// looked up again at most, minNameTTL and maxNameAge bound DNS TTL
	// caching and hard expiration when refreshes fail, and lookupTimeout
	// bounds one such lookup: long enough for the resolver to be asked a
	// second time.
	lookupEvery   = time.Minute
	minNameTTL    = 10 * time.Second
	maxNameAge    = 5 * time.Minute
	lookupTimeout = 15 * time.Second
	// dnsRetryAfter is how long a UDP query waits before retrying once,
	// and udpLookupTimeout bounds the whole UDP phase before falling back
	// to TCP when UDP is blocked or dropped.
	dnsRetryAfter    = time.Second
	udpLookupTimeout = 2 * time.Second
)

// Control is the socket option a probe's sockets carry, as a
// net.Dialer's Control.
type Control = func(network, address string, c syscall.RawConn) error

// dialer opens the probe's connections: TCP over IPv4 to port 443 of a
// public address, on sockets that carry the asker's socket option. A
// name is resolved directly at the sandbox's resolver, on a socket with
// the same option, without consulting the host's resolver or hosts file:
// under a tunnel those may answer with addresses that stand in for the
// real ones.
//
// The sandbox's resolver is answered for so too, by an Interface where
// names are answered with stand-in addresses. A probe that is sent by
// such an Interface says so, with ReachingStandIns, and its connection
// is then made to a stand-in address as to a public one: it is the one
// address the probe URL's name has there. No other probe's is.
//
// The addresses of a name are kept per Interface in use and its change
// count: a probe waits for a lookup only the first time, and a name
// query that is lost costs no probe. They are looked up again every
// lookupEvery, beside the probes. When the Interface in use changes or
// its change count advances, what was kept is dropped and any background
// lookup in flight is canceled and its result discarded.
type dialer struct {
	// lookup returns the IPv4 addresses of a name. Tests may set lookup
	// alone; production code also sets lookupTTL to honor record TTLs.
	lookup    func(ctx context.Context, name string) ([]netip.Addr, error)
	lookupTTL func(ctx context.Context, name string) ([]netip.Addr, time.Duration, error)
	// connect opens a TCP connection.
	connect func(ctx context.Context, to netip.AddrPort) (net.Conn, error)
	now     func() time.Time

	mu          sync.Mutex
	scope       interfaceScope
	gen         uint64
	scopeCtx    context.Context
	scopeCancel context.CancelFunc
	names       map[asked]*knownName
}

// interfaceScope identifies one Interface in use and its change count.
type interfaceScope struct {
	iface  string
	change uint64
}

// asked is a name as a probe asks for it: by itself or by an Interface
// where names are answered with stand-in addresses, scoped to the
// Interface in use and its change count.
type asked struct {
	name     string
	standIns bool
	scope    interfaceScope
}

// reachingStandIns is what the context of a probe carries that reaches
// stand-in addresses.
type reachingStandIns struct{}

// interfaceScopeKey is what the context of a probe carries for the
// Interface in use and its change count.
type interfaceScopeKey struct{}

// ReachingStandIns returns the context of a probe that is sent by an
// Interface where names are answered with stand-in addresses: its
// connection is made to such an address too.
func ReachingStandIns(ctx context.Context) context.Context {
	return context.WithValue(ctx, reachingStandIns{}, true)
}

// ReachesStandIns reports whether ctx is a context that
// ReachingStandIns returned, or comes of one.
func ReachesStandIns(ctx context.Context) bool {
	reaches, _ := ctx.Value(reachingStandIns{}).(bool)
	return reaches
}

// ByInterface returns a context scoped to one Interface in use and its
// change count, so cached name lookups are kept apart across interfaces
// and across interface recreations.
func ByInterface(ctx context.Context, iface string, change uint64) context.Context {
	return context.WithValue(ctx, interfaceScopeKey{}, interfaceScope{iface: iface, change: change})
}

func interfaceOf(ctx context.Context) interfaceScope {
	scope, _ := ctx.Value(interfaceScopeKey{}).(interfaceScope)
	return scope
}

// knownName is where a name was last found.
type knownName struct {
	addrs []netip.Addr
	// looked is when they were looked up, or when a lookup to replace
	// them last began.
	looked time.Time
	// refreshEvery is how long before a background refresh starts.
	refreshEvery time.Duration
	// expires is the hard deadline after which an unrefreshed entry is
	// discarded instead of reused indefinitely.
	expires time.Time
}

func newDialer(resolver netip.Addr, control Control) *dialer {
	resolverAddr := netip.AddrPortFrom(resolver, 53).String()
	dialResolver := func(ctx context.Context, network string) (net.Conn, error) {
		d := net.Dialer{Control: control, Timeout: HoldTimeout}
		return d.DialContext(ctx, network, resolverAddr)
	}
	return &dialer{
		lookup: func(ctx context.Context, name string) ([]netip.Addr, error) {
			return lookupIPv4(ctx, name, dialResolver)
		},
		lookupTTL: func(ctx context.Context, name string) ([]netip.Addr, time.Duration, error) {
			return lookupIPv4TTL(ctx, name, dialResolver)
		},
		connect: func(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
			d := net.Dialer{Control: control, Timeout: HoldTimeout}
			return d.DialContext(ctx, "tcp4", to.String())
		},
		now: time.Now,
	}
}

func (d *dialer) lookupWithTTL(ctx context.Context, name string) ([]netip.Addr, time.Duration, error) {
	if d.lookupTTL != nil {
		return d.lookupTTL(ctx, name)
	}
	addrs, err := d.lookup(ctx, name)
	return addrs, lookupEvery, err
}

var errWrongDNSReply = errors.New("unexpected DNS reply")

// dnsRCodeError is a non-success RCode returned by a reachable resolver,
// distinguishing DNS-level failures (such as NXDOMAIN) from UDP transport
// failures that should fall back to TCP.
type dnsRCodeError struct {
	rcode dnsmessage.RCode
}

func (e dnsRCodeError) Error() string {
	return fmt.Sprintf("DNS lookup failed: %s", e.rcode)
}

// lookupIPv4 queries the configured resolver directly for IPv4 (A)
// records of name using dnsmessage over dialResolver, never consulting
// /etc/hosts or the system resolver.
func lookupIPv4(ctx context.Context, name string, dialResolver func(ctx context.Context, network string) (net.Conn, error)) ([]netip.Addr, error) {
	addrs, _, err := lookupIPv4TTL(ctx, name, dialResolver)
	return addrs, err
}

func lookupIPv4TTL(ctx context.Context, name string, dialResolver func(ctx context.Context, network string) (net.Conn, error)) ([]netip.Addr, time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	// Rooted, so that no search domain is tried.
	fqdn := strings.TrimSuffix(name, ".") + "."
	qname, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return nil, 0, fmt.Errorf("invalid DNS name %q: %w", name, err)
	}
	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, 0, err
	}
	id := binary.BigEndian.Uint16(idBytes[:])
	msg := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               id,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{{
			Name:  qname,
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	}
	query, err := msg.Pack()
	if err != nil {
		return nil, 0, err
	}

	deadline := time.Now().Add(HoldTimeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}

	udpDeadline := time.Now().Add(udpLookupTimeout)
	if deadline.Before(udpDeadline) {
		udpDeadline = deadline
	}
	udpCtx, cancelUDP := context.WithDeadline(ctx, udpDeadline)
	addrs, ttl, truncated, err := exchangeDNSUDP(udpCtx, dialResolver, query, id, qname, udpDeadline)
	cancelUDP()
	var rcodeErr dnsRCodeError
	if truncated || (err != nil && !errors.As(err, &rcodeErr) && ctx.Err() == nil && time.Now().Before(deadline)) {
		addrs, ttl, err = exchangeDNSTCP(ctx, dialResolver, query, id, qname, deadline)
	}
	if err != nil {
		return nil, 0, err
	}
	if len(addrs) == 0 {
		return nil, 0, fmt.Errorf("no IPv4 address for %s", name)
	}
	return addrs, ttl, nil
}

func exchangeDNSUDP(ctx context.Context, dialResolver func(ctx context.Context, network string) (net.Conn, error), query []byte, id uint16, qname dnsmessage.Name, deadline time.Time) ([]netip.Addr, time.Duration, bool, error) {
	conn, err := dialResolver(ctx, "udp4")
	if err != nil {
		return nil, 0, false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		conn.SetDeadline(time.Unix(1, 0))
	})
	defer stop()

	buf := make([]byte, 4096)
	for attempt := range 2 {
		if err := ctx.Err(); err != nil {
			return nil, 0, false, err
		}
		attemptDeadline := deadline
		if attempt == 0 {
			if retryAt := time.Now().Add(dnsRetryAfter); retryAt.Before(attemptDeadline) {
				attemptDeadline = retryAt
			}
		}
		if err := conn.SetDeadline(attemptDeadline); err != nil {
			return nil, 0, false, err
		}
		if _, err := conn.Write(query); err != nil {
			if ctx.Err() != nil {
				return nil, 0, false, ctx.Err()
			}
			return nil, 0, false, err
		}
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					return nil, 0, false, ctx.Err()
				}
				var ne net.Error
				if attempt == 0 && errors.As(err, &ne) && ne.Timeout() && time.Now().Before(deadline) {
					break
				}
				return nil, 0, false, err
			}
			addrs, ttl, truncated, err := parseDNSReply(id, qname, buf[:n])
			if errors.Is(err, errWrongDNSReply) {
				continue
			}
			return addrs, ttl, truncated, err
		}
	}
	return nil, 0, false, context.DeadlineExceeded
}

func exchangeDNSTCP(ctx context.Context, dialResolver func(ctx context.Context, network string) (net.Conn, error), query []byte, id uint16, qname dnsmessage.Name, deadline time.Time) ([]netip.Addr, time.Duration, error) {
	conn, err := dialResolver(ctx, "tcp4")
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() {
		conn.SetDeadline(time.Unix(1, 0))
	})
	defer stop()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, 0, err
	}
	framed := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(framed[:2], uint16(len(query)))
	copy(framed[2:], query)
	if _, err := conn.Write(framed); err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	reply := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
	if _, err := io.ReadFull(conn, reply); err != nil {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		return nil, 0, err
	}
	addrs, ttl, _, err := parseDNSReply(id, qname, reply)
	return addrs, ttl, err
}

func parseDNSReply(id uint16, qname dnsmessage.Name, pkt []byte) ([]netip.Addr, time.Duration, bool, error) {
	var p dnsmessage.Parser
	hdr, err := p.Start(pkt)
	if err != nil || !hdr.Response || hdr.ID != id {
		return nil, 0, false, errWrongDNSReply
	}
	q, err := p.Question()
	if err != nil || q.Type != dnsmessage.TypeA || q.Class != dnsmessage.ClassINET || !strings.EqualFold(q.Name.String(), qname.String()) {
		return nil, 0, false, errWrongDNSReply
	}
	if err := p.SkipAllQuestions(); err != nil {
		return nil, 0, false, err
	}
	if hdr.Truncated {
		return nil, 0, true, nil
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		return nil, 0, false, dnsRCodeError{rcode: hdr.RCode}
	}
	cnames := map[string]string{}
	cnameTTLs := map[string]uint32{}
	records := map[string][]netip.Addr{}
	recordTTLs := map[string]uint32{}
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, 0, false, err
		}
		if ah.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, false, err
			}
			continue
		}
		owner := strings.ToLower(ah.Name.String())
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return nil, 0, false, err
			}
			records[owner] = append(records[owner], netip.AddrFrom4(r.A))
			if cur, ok := recordTTLs[owner]; !ok || ah.TTL < cur {
				recordTTLs[owner] = ah.TTL
			}
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return nil, 0, false, err
			}
			cnames[owner] = strings.ToLower(r.CNAME.String())
			if cur, ok := cnameTTLs[owner]; !ok || ah.TTL < cur {
				cnameTTLs[owner] = ah.TTL
			}
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, 0, false, err
			}
		}
	}
	var addrs []netip.Addr
	var minTTL uint32
	hasTTL := false
	noteTTL := func(v uint32) {
		if !hasTTL || v < minTTL {
			minTTL = v
			hasTTL = true
		}
	}
	cur := strings.ToLower(qname.String())
	for range 16 {
		if found := records[cur]; len(found) > 0 {
			addrs = append(addrs, found...)
			noteTTL(recordTTLs[cur])
		}
		next, ok := cnames[cur]
		if !ok || next == cur {
			break
		}
		noteTTL(cnameTTLs[cur])
		cur = next
	}
	ttl := lookupEvery
	if hasTTL {
		ttl = clampNameTTL(time.Duration(minTTL) * time.Second)
	}
	return addrs, ttl, false, nil
}

func clampNameTTL(ttl time.Duration) time.Duration {
	if ttl < minNameTTL {
		return minNameTTL
	}
	if ttl > maxNameAge {
		return maxNameAge
	}
	return ttl
}

// enterScopeLocked resets cached names and cancels any in-flight
// background refreshes when moving to a new Interface in use or change
// count.
func (d *dialer) enterScopeLocked(scope interfaceScope) {
	if d.scopeCancel != nil {
		d.scopeCancel()
	}
	d.gen++
	d.scope = scope
	d.scopeCtx, d.scopeCancel = context.WithCancel(context.Background())
	d.names = nil
}

// useInterface updates the dialer's current Interface in use, clearing
// cached entries and canceling any background lookups from another.
func (d *dialer) useInterface(scope interfaceScope) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if scope == d.scope || scope.change < d.scope.change {
		return
	}
	d.enterScopeLocked(scope)
}

// addresses returns where a name is: where it was last found, if it was,
// and otherwise where a lookup finds it now.
func (d *dialer) addresses(ctx context.Context, name asked) ([]netip.Addr, error) {
	d.mu.Lock()
	if name.scope != (interfaceScope{}) {
		if name.scope.change < d.scope.change {
			d.mu.Unlock()
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return d.lookup(ctx, name.name)
		}
		if name.scope != d.scope {
			d.enterScopeLocked(name.scope)
		}
	}
	if d.scopeCtx == nil {
		d.scopeCtx, d.scopeCancel = context.WithCancel(context.Background())
	}
	gen, scopeCtx := d.gen, d.scopeCtx
	now := d.now()
	if known := d.names[name]; known != nil {
		if !now.Before(known.expires) {
			delete(d.names, name)
		} else {
			if now.Sub(known.looked) >= known.refreshEvery {
				// One lookup at a time, and the probe does not wait for it.
				known.looked = now
				go d.lookAgain(scopeCtx, gen, name)
			}
			addrs := known.addrs
			d.mu.Unlock()
			return addrs, nil
		}
	}
	d.mu.Unlock()
	addrs, ttl, err := d.lookupWithTTL(ctx, name.name)
	if err == nil {
		d.keep(gen, name, addrs, ttl)
	}
	return addrs, err
}

// lookAgain replaces what is kept of a name with what a lookup finds.
// If the lookup fails or the Interface in use changed meanwhile, what
// is kept stays until its hard expiry (or was already dropped).
func (d *dialer) lookAgain(scopeCtx context.Context, gen uint64, name asked) {
	ctx, cancel := context.WithTimeout(scopeCtx, lookupTimeout)
	defer cancel()
	if addrs, ttl, err := d.lookupWithTTL(ctx, name.name); err == nil {
		d.keep(gen, name, addrs, ttl)
	}
}

// keep keeps the addresses a name was found at, of those a probe that
// asks so connects to, provided the Interface in use has not changed
// since the lookup began. A name found at none is not kept: the next
// probe looks it up.
func (d *dialer) keep(gen uint64, name asked, addrs []netip.Addr, ttl time.Duration) {
	var kept []netip.Addr
	for _, a := range addrs {
		if sandbox.CarriesTo(a, name.standIns) {
			kept = append(kept, a)
		}
	}
	if addrs = kept; len(addrs) == 0 {
		return
	}
	ttl = clampNameTTL(ttl)
	refresh := min(lookupEvery, ttl)
	hardTTL := max(2*ttl, 30*time.Second)
	if ttl >= lookupEvery {
		hardTTL = max(2*ttl, 2*lookupEvery)
	}
	if hardTTL > maxNameAge {
		hardTTL = maxNameAge
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if gen != d.gen {
		return
	}
	if d.names == nil {
		d.names = map[asked]*knownName{}
	}
	now := d.now()
	d.names[name] = &knownName{
		addrs:        addrs,
		looked:       now,
		refreshEvery: refresh,
		expires:      now.Add(hardTTL),
	}
}

// dial is an http.Transport's DialContext.
func (d *dialer) dial(ctx context.Context, _, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if port != sandbox.ProbePort {
		return nil, fmt.Errorf("the probe reaches port %s only, not %s", sandbox.ProbePort, port)
	}
	standIns := ReachesStandIns(ctx)
	var addrs []netip.Addr
	if literal, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{literal}
	} else if addrs, err = d.addresses(ctx, asked{name: host, standIns: standIns, scope: interfaceOf(ctx)}); err != nil {
		return nil, err
	}
	err = fmt.Errorf("%s has no address", host)
	for _, a := range addrs {
		a = a.Unmap()
		if !sandbox.CarriesTo(a, standIns) {
			err = fmt.Errorf("%s is at %s, which is not a public IPv4 address", host, a)
			if standIns {
				err = fmt.Errorf("%s is at %s, which is neither a public IPv4 address nor a stand-in address", host, a)
			}
			continue
		}
		var c net.Conn
		if c, err = d.connect(ctx, netip.AddrPortFrom(a, 443)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

// Client sends probes: each an HTTPS GET on a connection of its own.
type Client struct {
	http   *http.Client
	dialer *dialer
}

// New makes a Client whose sockets carry control and whose names are
// looked up at resolver. pin, when set, is the base64 SHA-256 of the
// public key the endpoints must present. A Client with no socket option
// is not made: a probe's socket is never one the system routes as it
// likes.
func New(resolver netip.Addr, pin string, control Control) (*Client, error) {
	if control == nil {
		return nil, errors.New("a probe's sockets carry a socket option, and none was given")
	}
	if !resolver.Is4() || !sandbox.PublicAddress(resolver) {
		return nil, fmt.Errorf("the resolver %s is not a public IPv4 address", resolver)
	}
	d := newDialer(resolver, control)
	c, err := newClient(pin, d.dial)
	if err != nil {
		return nil, err
	}
	c.dialer = d
	return c, nil
}

// InterfaceInUse tells the Client which Interface is in use and its
// change count, dropping cached lookups from any other and canceling
// any background lookup in flight.
func (c *Client) InterfaceInUse(iface string, change uint64) {
	if c.dialer != nil {
		c.dialer.useInterface(interfaceScope{iface: iface, change: change})
	}
}

// newClient makes a Client whose connections dial opens.
func newClient(pin string, dial func(ctx context.Context, network, address string) (net.Conn, error)) (*Client, error) {
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if pin != "" {
		want, err := base64.StdEncoding.DecodeString(pin)
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("the probe pin is not a base64 SHA-256")
		}
		// The pin replaces the certificate authorities: the endpoint is
		// trusted for its key and for nothing else.
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the probe endpoint presented no certificate")
			}
			cert, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return errors.New("the probe endpoint's key does not match the pin")
			}
			return nil
		}
	}
	return &Client{http: &http.Client{
		Timeout: HoldTimeout,
		// The transport names no proxy: a probe goes where its socket
		// leads, whatever this process's environment says.
		Transport: &http.Transport{
			DialContext:         dial,
			TLSClientConfig:     tlsConfig,
			TLSHandshakeTimeout: HoldTimeout,
			// A new connection each time: the question is where a
			// connection made now exits, not one made a minute ago.
			DisableKeepAlives: true,
		},
		// A redirect would let the endpoint send the probe elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Fetch returns the body of an HTTPS GET, trimmed.
func (c *Client) Fetch(ctx context.Context, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	if req.URL.Scheme != "https" {
		return "", errors.New("the probe requires an HTTPS endpoint")
	}
	res, err := c.http.Do(req)
	if err != nil {
		// The transport detaches dials from request cancellation. Release any
		// abandoned dial, including one waiting for a TLS handshake.
		c.http.CloseIdleConnections()
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the endpoint answered %s", res.Status)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, bodyLimit))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(body)), nil
}

// ExitAddress asks one probe URL what address it was called from. What
// is no address is no answer.
func (c *Client) ExitAddress(ctx context.Context, url string) (netip.Addr, error) {
	body, err := c.Fetch(ctx, url)
	if err != nil {
		return netip.Addr{}, err
	}
	return sandbox.ParseExitAddress(body)
}
