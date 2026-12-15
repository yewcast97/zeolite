package probe

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// echo is an HTTPS server that answers as a probe endpoint does.
type echo struct {
	server *httptest.Server
	mu     sync.Mutex
	// answers are the bodies by path, and conns counts connections.
	answers map[string]string
	conns   int
}

func newEcho(t *testing.T) *echo {
	e := &echo{answers: map[string]string{"/ip": "203.0.114.7\n", "/timezone": "Europe/Berlin\n"}}
	e.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		body, ok := e.answers[r.URL.Path]
		e.mu.Unlock()
		switch {
		case r.URL.Path == "/elsewhere":
			http.Redirect(w, r, "/ip", http.StatusFound)
		case !ok:
			http.NotFound(w, r)
		default:
			w.Write([]byte(body))
		}
	}))
	e.server.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			e.mu.Lock()
			e.conns++
			e.mu.Unlock()
		}
	}
	e.server.StartTLS()
	t.Cleanup(e.server.Close)
	return e
}

func (e *echo) answer(path, body string) {
	e.mu.Lock()
	e.answers[path] = body
	e.mu.Unlock()
}

func (e *echo) connections() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.conns
}

// pin is the pin of the key the server presents.
func (e *echo) pin() string {
	sum := sha256.Sum256(e.server.Certificate().RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// dial connects to the server whatever address is asked for, as the
// internet would carry a probe to its endpoint.
func (e *echo) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp4", e.server.Listener.Addr().String())
}

// client makes a Client that reaches the echo, with its pin unless
// another is given.
func (e *echo) client(t *testing.T, pin *string) *Client {
	t.Helper()
	p := e.pin()
	if pin != nil {
		p = *pin
	}
	c, err := newClient(p, e.dial)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestProbe(t *testing.T) {
	e := newEcho(t)
	ctx := context.Background()
	const url = "https://probe.example.com/ip"

	c := e.client(t, nil)
	if a, err := c.ExitAddress(ctx, url); err != nil || a != netip.MustParseAddr("203.0.114.7") {
		t.Fatalf("a probe gave %v, %v", a, err)
	}
	// Each probe is a connection of its own: the question is where a
	// connection made now leaves from.
	c.ExitAddress(ctx, url)
	if n := e.connections(); n != 2 {
		t.Errorf("two probes made %d connections", n)
	}

	// An address is an answer whatever its family, without what it is
	// mapped in.
	for body, want := range map[string]string{"198.51.101.9": "198.51.101.9", "2606:4700:4700::7": "2606:4700:4700::7", "::ffff:198.51.101.9\n": "198.51.101.9"} {
		e.answer("/ip", body)
		if a, err := c.ExitAddress(ctx, url); err != nil || a.String() != want {
			t.Errorf("a probe answered with %q gave %v, %v", body, a, err)
		}
	}
	// What is no address is no answer.
	for _, body := range []string{"", "not an address", "203.0.114.7 203.0.114.8", "fe80::1%en0", strings.Repeat("9", 200)} {
		e.answer("/ip", body)
		if a, err := c.ExitAddress(ctx, url); err == nil {
			t.Errorf("a probe answered with %q gave %v", body, a)
		}
	}
	e.answer("/ip", "203.0.114.7")

	// What is not an answer: another status, a redirect, another key.
	wrongPin, noPin := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size)), ""
	for what, ask := range map[string]func() (netip.Addr, error){
		"a path the endpoint does not have": func() (netip.Addr, error) { return c.ExitAddress(ctx, "https://probe.example.com/missing") },
		"a redirect":                        func() (netip.Addr, error) { return c.ExitAddress(ctx, "https://probe.example.com/elsewhere") },
		"a key that does not match the pin": func() (netip.Addr, error) { return e.client(t, &wrongPin).ExitAddress(ctx, url) },
		"a certificate no authority signed": func() (netip.Addr, error) { return e.client(t, &noPin).ExitAddress(ctx, url) },
	} {
		if a, err := ask(); err == nil {
			t.Errorf("%s gave %v, want the probe unanswered", what, a)
		}
	}

	// A probe that hangs is unanswered when its time is up.
	slow, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	hung := e.client(t, nil)
	hung.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	if a, err := hung.ExitAddress(slow, url); err == nil {
		t.Errorf("a probe that hung gave %v", a)
	}

	// Fetch returns what was answered, trimmed, and no more than an
	// address takes.
	if tz, err := c.Fetch(ctx, "https://probe.example.com/timezone"); err != nil || tz != "Europe/Berlin" {
		t.Errorf("fetching the timezone gave %q, %v", tz, err)
	}
	e.answer("/timezone", strings.Repeat("x", 500))
	if body, err := c.Fetch(ctx, "https://probe.example.com/timezone"); err != nil || len(body) != bodyLimit {
		t.Errorf("a long answer was read to %d bytes (%v), want %d", len(body), err, bodyLimit)
	}
}

// A Client is made with a socket option, a public resolver and a pin
// that is one, or not at all. It keeps no connection, follows no
// redirect and asks no proxy, whatever the environment names.
func TestAClientIsMadeOnlyAsAProbeAsks(t *testing.T) {
	control := func(string, string, syscall.RawConn) error { return nil }
	resolver := netip.MustParseAddr("1.1.1.1")
	if _, err := New(resolver, "", nil); err == nil {
		t.Error("a Client was made with no socket option")
	}
	for _, r := range []string{"192.168.1.1", "127.0.0.1", "2606:4700:4700::1111", "100.100.100.100"} {
		if _, err := New(netip.MustParseAddr(r), "", control); err == nil {
			t.Errorf("a Client was made with the resolver %s", r)
		}
	}
	if _, err := New(netip.Addr{}, "", control); err == nil {
		t.Error("a Client was made with no resolver")
	}
	for _, pin := range []string{"AAAA", "not base64", base64.StdEncoding.EncodeToString(make([]byte, 20))} {
		if _, err := New(resolver, pin, control); err == nil {
			t.Errorf("a Client was made with the pin %q", pin)
		}
	}

	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:9")
	c, err := New(resolver, "", control)
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := c.http.Transport.(*http.Transport)
	if !ok || transport.Proxy != nil || !transport.DisableKeepAlives || transport.DialContext == nil || transport.DialTLSContext != nil {
		t.Fatalf("the transport is %+v", c.http.Transport)
	}
	if c.http.Timeout != HoldTimeout || c.http.CheckRedirect == nil || c.http.Jar != nil {
		t.Errorf("the client is %+v", c.http)
	}
}

// The socket option is on every socket a Client makes: the one to the
// resolver and the one to the endpoint. One that fails makes no socket.
func TestEverySocketCarriesTheSocketOption(t *testing.T) {
	var mu sync.Mutex
	var controlled []string
	refused := errors.New("refused by the test")
	control := func(network, address string, _ syscall.RawConn) error {
		mu.Lock()
		defer mu.Unlock()
		controlled = append(controlled, network+" "+address)
		return refused
	}
	c, err := New(netip.MustParseAddr("1.1.1.1"), "", control)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// An address: one socket, to it. A name: the resolver first, and
	// nothing after a lookup that failed.
	if _, err := c.ExitAddress(ctx, "https://203.0.114.9/ip"); !errors.Is(err, refused) {
		t.Errorf("a probe whose socket option failed gave %v", err)
	}
	if _, err := c.ExitAddress(ctx, "https://probe.example.com/ip"); err == nil {
		t.Error("a probe whose name could not be looked up was answered")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(controlled) < 2 || controlled[0] != "tcp4 203.0.114.9:443" {
		t.Fatalf("the socket option was asked for %q", controlled)
	}
	for _, socket := range controlled[1:] {
		if socket != "udp4 1.1.1.1:53" && socket != "tcp4 1.1.1.1:53" {
			t.Errorf("a socket was made for %q: a name is looked up at the resolver alone", socket)
		}
	}
}

// The probe's sockets go to port 443 of public IPv4 addresses and
// nowhere else, whatever a probe URL names or a resolver answers.
func TestDialer(t *testing.T) {
	var looked []string
	var connected []netip.AddrPort
	answers := map[string][]netip.Addr{
		"probe.example.com":   {netip.MustParseAddr("203.0.114.80")},
		"inside.example.com":  {netip.MustParseAddr("192.168.5.2")},
		"mixed.example.com":   {netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("203.0.114.81")},
		"nowhere.example.com": nil,
	}
	d := &dialer{
		lookup: func(_ context.Context, name string) ([]netip.Addr, time.Duration, error) {
			looked = append(looked, name)
			return answers[name], lookupEvery, nil
		},
		connect: func(_ context.Context, to netip.AddrPort) (net.Conn, error) {
			connected = append(connected, to)
			client, server := net.Pipe()
			server.Close()
			return client, nil
		},
		now: time.Now,
	}
	tests := []struct {
		address string
		want    string // where it connects, empty when it must not
	}{
		{"probe.example.com:443", "203.0.114.80:443"},
		{"203.0.114.9:443", "203.0.114.9:443"},
		{"mixed.example.com:443", "203.0.114.81:443"},
		{"probe.example.com:80", ""},
		{"probe.example.com:8443", ""},
		{"inside.example.com:443", ""},
		{"nowhere.example.com:443", ""},
		{"127.0.0.1:443", ""},
		{"192.168.5.2:443", ""},
		{"172.30.0.2:443", ""},
		{"169.254.169.254:443", ""},
		{"198.18.0.1:443", ""},
		{"203.0.113.7:443", ""},
		{"[::1]:443", ""},
		{"[2606:4700:4700::1111]:443", ""},
		{"[::ffff:10.0.0.1]:443", ""},
	}
	for _, tt := range tests {
		connected = nil
		c, err := d.dial(context.Background(), "tcp", tt.address)
		got := ""
		if len(connected) > 0 {
			got = connected[len(connected)-1].String()
		}
		if got != tt.want || len(connected) > 1 || (err == nil) != (tt.want != "") {
			t.Errorf("dialing %s connected to %v (error %v), want %q", tt.address, connected, err, tt.want)
		}
		if c != nil {
			c.Close()
		}
	}
	if joined := strings.Join(looked, " "); strings.Contains(joined, "203.0.114.9") || !strings.Contains(joined, "probe.example.com") {
		t.Errorf("the dialer looked up %q: an address needs no lookup, a name does", joined)
	}
}

// A probe that is sent by an Interface where names are answered with
// stand-in addresses connects to one, by a name or by itself, and to
// nothing else that is not public. No other probe connects to one. What
// is kept of a name is kept apart for the two: a name that stood at a
// stand-in address by one Interface is looked up again for a probe that
// reaches none.
func TestDialerReachesStandInAddressesOnlyForAProbeThatSaysSo(t *testing.T) {
	lookups := 0
	var connected []netip.AddrPort
	answer := []netip.Addr{netip.MustParseAddr("198.18.0.13")}
	d := &dialer{
		lookup: func(_ context.Context, name string) ([]netip.Addr, time.Duration, error) {
			lookups++
			if name == "inside.example.com" {
				return []netip.Addr{netip.MustParseAddr("192.168.5.2")}, lookupEvery, nil
			}
			return answer, lookupEvery, nil
		},
		connect: func(_ context.Context, to netip.AddrPort) (net.Conn, error) {
			connected = append(connected, to)
			client, server := net.Pipe()
			server.Close()
			return client, nil
		},
		now: time.Now,
	}
	plain, standIns := context.Background(), ReachingStandIns(context.Background())
	if ReachesStandIns(plain) || !ReachesStandIns(standIns) {
		t.Fatal("a context does not say what it was made to say")
	}
	within, cancel := context.WithTimeout(standIns, time.Minute)
	defer cancel()
	if !ReachesStandIns(within) {
		t.Error("a context that comes of one that reaches stand-in addresses does not")
	}
	dial := func(ctx context.Context, address string) string {
		t.Helper()
		connected = nil
		c, err := d.dial(ctx, "tcp", address)
		if c != nil {
			c.Close()
		}
		if len(connected) > 1 || (err == nil) != (len(connected) == 1) {
			t.Fatalf("dialing %s connected to %v with the error %v", address, connected, err)
		}
		if len(connected) == 0 {
			return ""
		}
		return connected[0].String()
	}

	if got := dial(plain, "probe.example.com:443"); got != "" {
		t.Errorf("a probe that reaches no stand-in address connected to %s", got)
	}
	for range 2 {
		if got := dial(standIns, "probe.example.com:443"); got != "198.18.0.13:443" {
			t.Errorf("a probe that reaches stand-in addresses connected to %q, want the one its name stands at", got)
		}
	}
	// One lookup for the probe that reaches none, which keeps nothing it
	// can use, and one for the two that do.
	if lookups != 2 {
		t.Errorf("%d lookups, want two", lookups)
	}
	// By another Interface the name is elsewhere: what was kept for the
	// probes that reach stand-in addresses is not what this one is given.
	answer = []netip.Addr{netip.MustParseAddr("203.0.114.80")}
	if got := dial(plain, "probe.example.com:443"); got != "203.0.114.80:443" {
		t.Errorf("once the name was at a public address, a probe that reaches no stand-in address connected to %q", got)
	}
	if got := dial(standIns, "probe.example.com:443"); got != "198.18.0.13:443" {
		t.Errorf("a probe that reaches stand-in addresses connected to %q, want where its name was kept", got)
	}

	for address, want := range map[string]string{
		"198.19.255.254:443":     "198.19.255.254:443",
		"203.0.114.9:443":        "203.0.114.9:443",
		"198.18.0.13:80":         "",
		"inside.example.com:443": "",
		"192.168.5.2:443":        "",
		"127.0.0.1:443":          "",
		"10.0.0.1:443":           "",
		"100.64.0.1:443":         "",
		"169.254.169.254:443":    "",
		"[::1]:443":              "",
	} {
		if got := dial(standIns, address); got != want {
			t.Errorf("a probe that reaches stand-in addresses, dialing %s, connected to %q, want %q", address, got, want)
		}
	}
	if got := dial(plain, "198.18.0.13:443"); got != "" {
		t.Errorf("a probe that reaches no stand-in address connected to %s", got)
	}
}

// What a probe says of itself reaches the dial of its connection,
// through the client: a request's context is the one its connection is
// made under.
func TestWhatAProbeSaysReachesItsDial(t *testing.T) {
	e := newEcho(t)
	var mu sync.Mutex
	var said []bool
	c, err := newClient(e.pin(), func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		said = append(said, ReachesStandIns(ctx))
		mu.Unlock()
		return e.dial(ctx, network, address)
	})
	if err != nil {
		t.Fatal(err)
	}
	const url = "https://probe.example.com/ip"
	if _, err := c.ExitAddress(context.Background(), url); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExitAddress(ReachingStandIns(context.Background()), url); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Fetch(ReachingStandIns(context.Background()), "https://probe.example.com/timezone"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(said) != 3 || said[0] || !said[1] || !said[2] {
		t.Errorf("the dials of three probes, of which the last two reach stand-in addresses, were told %v", said)
	}
}

// The addresses of a probe URL's name are kept: a probe waits for a
// lookup the first time only, and they are looked up again each
// lookupEvery, beside the probes.
func TestDialerKeepsWhereANameIs(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(1000, 0)
	lookups := 0
	found := netip.MustParseAddr("203.0.114.80")
	var fail error
	var connected netip.AddrPort
	d := &dialer{
		lookup: func(context.Context, string) ([]netip.Addr, time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			lookups++
			if fail != nil {
				return nil, 0, fail
			}
			return []netip.Addr{found}, lookupEvery, nil
		},
		connect: func(_ context.Context, to netip.AddrPort) (net.Conn, error) {
			mu.Lock()
			defer mu.Unlock()
			connected = to
			client, server := net.Pipe()
			server.Close()
			return client, nil
		},
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	}
	// dialed is where a probe of the name connects, and how many lookups
	// there have been by then.
	dialed := func(name string) (string, int) {
		t.Helper()
		c, err := d.dial(context.Background(), "tcp", name+":443")
		if err != nil {
			t.Fatalf("dialing %s: %v", name, err)
		}
		c.Close()
		mu.Lock()
		defer mu.Unlock()
		return connected.Addr().String(), lookups
	}
	// eventually waits for what a lookup beside the probes brings about.
	eventually := func(what string, holds func() bool) {
		t.Helper()
		for deadline := time.Now().Add(5 * time.Second); !holds(); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("it never came about that %s", what)
			}
		}
	}
	set := func(change func()) {
		mu.Lock()
		defer mu.Unlock()
		change()
	}

	for range 3 {
		if to, n := dialed("probe.example.com"); to != "203.0.114.80" || n != 1 {
			t.Fatalf("a probe connected to %s after %d lookups, want one lookup for all of them", to, n)
		}
	}

	// The name moves. Once lookupEvery is over, a probe still goes where
	// the name was, without waiting, and a lookup begins beside it.
	set(func() { found = netip.MustParseAddr("203.0.114.81"); now = now.Add(lookupEvery) })
	if to, _ := dialed("probe.example.com"); to != "203.0.114.80" {
		t.Errorf("the probe that began the lookup connected to %s: it waited for it", to)
	}
	eventually("a probe goes where the name is now", func() bool {
		to, _ := dialed("probe.example.com")
		return to == "203.0.114.81"
	})
	if _, n := dialed("probe.example.com"); n != 2 {
		t.Errorf("%d lookups, want the first and one more", n)
	}

	// A lookup that fails leaves what is kept.
	set(func() { fail = errors.New("no answer"); now = now.Add(lookupEvery) })
	dialed("probe.example.com")
	eventually("the lookup was made", func() bool {
		_, n := dialed("probe.example.com")
		return n == 3
	})
	if to, _ := dialed("probe.example.com"); to != "203.0.114.81" {
		t.Errorf("after a lookup that failed a probe connected to %s", to)
	}

	// A name that was never found is looked up by each probe until it is.
	if _, err := d.dial(context.Background(), "tcp", "other.example.com:443"); err == nil {
		t.Error("a name whose lookup failed was dialed")
	}
	set(func() { fail = nil })
	if to, n := dialed("other.example.com"); to != "203.0.114.81" || n != 5 {
		t.Errorf("a name found at the second try: connected to %s after %d lookups in all", to, n)
	}
}

// reaches reports how a file makes a socket or a request outside the
// one way a probe does: a net.Dialer without a Control, a net.Resolver
// without a Dial, an http.Client without a Transport, an http.Transport
// without DialContext or with a proxy/TLS dialer, a package-level dial,
// resolve or lookup, a default of net or net/http, tls.Dial/Dialer, a
// raw socket syscall, or anything that listens.
func reaches(file *ast.File) (found []string, dialers int) {
	imports := map[string]string{}
	for _, imp := range file.Imports {
		importPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		var local string
		if imp.Name != nil {
			local = imp.Name.Name
		} else {
			local = path.Base(importPath)
		}
		if local == "." {
			switch importPath {
			case "net", "net/http", "crypto/tls", "syscall", "golang.org/x/sys/unix":
				found = append(found, "dot import of "+importPath)
			}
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
	hasKey := func(lit *ast.CompositeLit, want string) bool {
		for _, elt := range lit.Elts {
			if kv, ok := elt.(*ast.KeyValueExpr); ok {
				if key, _ := kv.Key.(*ast.Ident); key != nil && key.Name == want {
					return true
				}
			}
		}
		return false
	}
	forbidden := map[string]map[string]bool{
		"net": {
			"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true,
			"LookupHost": true, "LookupIP": true, "LookupAddr": true, "LookupCNAME": true, "LookupTXT": true,
			"LookupSRV": true, "LookupMX": true, "LookupNS": true, "LookupPort": true, "LookupNetIP": true,
			"ResolveTCPAddr": true, "ResolveUDPAddr": true, "ResolveIPAddr": true, "ResolveUnixAddr": true,
			"DefaultResolver": true, "ListenConfig": true,
			"FileConn": true, "FileListener": true, "FilePacketConn": true,
		},
		"net/http": {
			"DefaultClient": true, "DefaultTransport": true, "Get": true, "Head": true, "Post": true, "PostForm": true,
			"ProxyFromEnvironment": true, "ProxyURL": true, "Server": true,
		},
		"crypto/tls": {
			"Dial": true, "DialWithDialer": true, "Dialer": true, "Listen": true, "NewListener": true,
		},
		"syscall": {
			"Socket": true, "Connect": true, "Bind": true, "Listen": true, "Accept": true, "Socketpair": true,
		},
		"golang.org/x/sys/unix": {
			"Socket": true, "Connect": true, "Bind": true, "Listen": true, "Accept": true, "Socketpair": true,
		},
	}
	controlled := map[*ast.SelectorExpr]bool{}
	withDial := map[*ast.SelectorExpr]bool{}
	withTransport := map[*ast.SelectorExpr]bool{}
	pointerTypes := map[*ast.SelectorExpr]bool{}
	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.StarExpr:
			if sel, ok := node.X.(*ast.SelectorExpr); ok {
				pointerTypes[sel] = true
			}
		case *ast.CompositeLit:
			sel, ok := node.Type.(*ast.SelectorExpr)
			if !ok {
				break
			}
			p := pkgPath(sel)
			switch {
			case p == "net" && sel.Sel.Name == "Dialer":
				if hasKey(node, "Control") {
					controlled[sel] = true
				}
			case p == "net" && sel.Sel.Name == "Resolver":
				if hasKey(node, "Dial") {
					withDial[sel] = true
				}
			case p == "net/http" && sel.Sel.Name == "Client":
				if hasKey(node, "Transport") {
					withTransport[sel] = true
				}
			case p == "net/http" && sel.Sel.Name == "Transport":
				if !hasKey(node, "DialContext") {
					found = append(found, "an http.Transport without DialContext")
				}
				if hasKey(node, "DialTLSContext") || hasKey(node, "DialTLS") || hasKey(node, "Dial") {
					found = append(found, "an http.Transport with an alternate dialer")
				}
			}
		case *ast.KeyValueExpr:
			if key, _ := node.Key.(*ast.Ident); key != nil && key.Name == "Proxy" {
				found = append(found, "a Proxy")
			}
		}
		return true
	})
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		for _, prefix := range []string{"Listen", "Accept", "Serve", "FileListener", "FilePacketConn"} {
			if strings.HasPrefix(sel.Sel.Name, prefix) {
				found = append(found, sel.Sel.Name)
			}
		}
		p := pkgPath(sel)
		if p == "" {
			return true
		}
		if forbidden[p][sel.Sel.Name] {
			found = append(found, path.Base(p)+"."+sel.Sel.Name)
		}
		switch {
		case p == "net" && sel.Sel.Name == "Dialer":
			dialers++
			if !controlled[sel] {
				found = append(found, "a net.Dialer without a Control")
			}
		case p == "net" && sel.Sel.Name == "Resolver":
			if !pointerTypes[sel] && !withDial[sel] {
				found = append(found, "a net.Resolver without a Dial")
			}
		case p == "net/http" && sel.Sel.Name == "Client":
			if !pointerTypes[sel] && !withTransport[sel] {
				found = append(found, "an http.Client without a Transport")
			}
		}
		return true
	})
	return found, dialers
}

// A probe's socket is made one way: by a net.Dialer that carries the
// asker's socket option. The package has no other dial, looks up no
// name but at its own resolver, uses no default of net or net/http and
// no proxy, and listens on nothing.
func TestEverySocketIsMadeWithTheSocketOption(t *testing.T) {
	names, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files, dialers := 0, 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		files++
		for _, imp := range file.Imports {
			switch path := strings.Trim(imp.Path.Value, `"`); path {
			case "os/exec", "net/rpc", "net/smtp", "net/http/httputil", "golang.org/x/net/proxy":
				t.Errorf("%s imports %s", name, path)
			}
		}
		found, n := reaches(file)
		dialers += n
		for _, how := range found {
			t.Errorf("%s uses %s: a probe's socket is made by a net.Dialer with the asker's Control, and by nothing else", name, how)
		}
	}
	if files != 1 || dialers != 2 {
		t.Errorf("read %d files with %d dialers: want the one file, with the dialer to the resolver and the one to the endpoint", files, dialers)
	}

	// The guard must be able to fail.
	sample := `package x
import ("context"; "crypto/tls"; mynet "net"; "net/http"; "syscall")
func f() {
	var d mynet.Dialer
	_ = mynet.Dialer{Timeout: 1}
	mynet.Dial("tcp", "x")
	mynet.LookupHost("x")
	mynet.ResolveTCPAddr("tcp", "x:443")
	(&mynet.Resolver{}).LookupNetIP(context.Background(), "ip4", "x")
	_ = mynet.DefaultResolver
	tls.Dial("tcp", "x:443", nil)
	(&tls.Dialer{}).DialContext(context.Background(), "tcp", "x:443")
	http.Get("x")
	(&http.Client{}).Get("https://x")
	new(http.Client).Do(nil)
	_ = &http.Transport{Proxy: http.ProxyFromEnvironment}
	ln, _ := mynet.Listen("tcp4", ":0"); ln.Accept()
	syscall.Socket(0, 0, 0)
	_ = d
}`
	file, err := parser.ParseFile(token.NewFileSet(), "x.go", sample, 0)
	if err != nil {
		t.Fatal(err)
	}
	found, _ := reaches(file)
	got := strings.Join(found, ", ")
	for _, want := range []string{
		"a net.Dialer without a Control",
		"net.Dial",
		"net.LookupHost",
		"net.ResolveTCPAddr",
		"a net.Resolver without a Dial",
		"net.DefaultResolver",
		"tls.Dial",
		"tls.Dialer",
		"http.Get",
		"an http.Client without a Transport",
		"an http.Transport without DialContext",
		"a Proxy",
		"http.ProxyFromEnvironment",
		"Listen",
		"Accept",
		"syscall.Socket",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the guard missed %s in code that has it: it found %s", want, got)
		}
	}
	if n := strings.Count(got, "a net.Dialer without a Control"); n != 2 {
		t.Errorf("the guard found %d dialers without a Control in code with two", n)
	}
	if n := strings.Count(got, "an http.Client without a Transport"); n != 2 {
		t.Errorf("the guard found %d http.Clients without a Transport in code with two", n)
	}
}

func TestAProbeRejectsPlainHTTPBeforeDialing(t *testing.T) {
	client, err := newClient("", func(context.Context, string, string) (net.Conn, error) {
		t.Error("a plain HTTP probe reached the dialer")
		return nil, errors.New("unexpected dial")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Fetch(context.Background(), "http://probe.example.com:443/ip"); err == nil {
		t.Error("a plain HTTP probe was accepted")
	}
}

// Does a dial that is under way end when its probe's context does?
func TestCancelingAProbeEndsItsDial(t *testing.T) {
	started := make(chan context.Context, 1)
	c, err := newClient("", func(ctx context.Context, _, _ string) (net.Conn, error) {
		started <- ctx
		<-ctx.Done()
		return nil, ctx.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.ExitAddress(ctx, "https://probe.example.com/ip")
		done <- err
	}()
	dialCtx := <-started
	cancel() // the Interface in use changed: underway.of ends the probe
	if err := <-done; err == nil {
		t.Fatal("answered")
	}
	select {
	case <-dialCtx.Done():
		t.Log("the dial ended with its probe")
	case <-time.After(3 * time.Second):
		_, hasDeadline := dialCtx.Deadline()
		t.Errorf("3s after the probe was ended its dial is still under way (deadline: %v)", hasDeadline)
	}
}

// A far end that takes the connection and then says nothing: is the
// connection let go of when the probe is over?
func TestAnExpiredProbeClosesASilentTLSConnection(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		for {
			if _, err := conn.Read(buf); err != nil { // reads the ClientHello, answers nothing
				close(closed)
				return
			}
		}
	}()
	c, err := newClient("", func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", ln.Addr().String())
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.ExitAddress(ctx, "https://probe.example.com/ip"); err == nil {
		t.Fatal("answered")
	}
	select {
	case <-closed:
		t.Log("the connection was closed with its probe")
	case <-time.After(4 * time.Second):
		t.Errorf("4s after the probe timed out, its connection is still open in the TLS handshake")
	}
}

// A name is looked up directly at the configured Resolver, never from
// the machine's /etc/hosts file.
func TestANameIsLookedUpAtTheResolverAndNotTheHostsFile(t *testing.T) {
	hosts, _ := os.ReadFile("/etc/hosts")
	if !strings.Contains(string(hosts), "localhost") {
		t.Skip("no localhost in /etc/hosts")
	}
	sockets := 0
	d := newDialer(netip.MustParseAddr("1.1.1.1"), func(string, string, syscall.RawConn) error {
		sockets++
		return errors.New("refused by the test")
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, _, err := d.lookup(ctx, "localhost")
	if err == nil || sockets == 0 {
		t.Errorf("lookup returned %v (%v) with %d resolver sockets; must query resolver and ignore /etc/hosts", addrs, err, sockets)
	}
}

// lookupIPv4 resolves A records directly over UDP (following CNAMEs and
// ignoring mismatched transaction IDs) and falls back to TCP when a UDP
// reply is truncated.
func TestDirectDNSLookup(t *testing.T) {
	udpPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpPC.Close()

	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	buildReply := func(req dnsmessage.Message, truncated bool) ([]byte, error) {
		q := req.Questions[0]
		reply := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:               req.ID,
				Response:         true,
				RecursionDesired: true,
				Truncated:        truncated,
			},
			Questions: []dnsmessage.Question{q},
		}
		if truncated {
			return reply.Pack()
		}
		switch strings.ToLower(q.Name.String()) {
		case "direct.example.com.":
			reply.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 114, 10}},
			}}
		case "alias.example.com.":
			target := dnsmessage.MustNewName("target.example.com.")
			reply.Answers = []dnsmessage.Resource{
				{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.CNAMEResource{CNAME: target},
				},
				{
					Header: dnsmessage.ResourceHeader{Name: target, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 114, 11}},
				},
				{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("unrelated.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
					Body:   &dnsmessage.AResource{A: [4]byte{198, 51, 101, 99}},
				},
			}
		case "big.example.com.":
			reply.Answers = []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 114, 12}},
			}}
		default:
			reply.Header.RCode = dnsmessage.RCodeNameError
		}
		return reply.Pack()
	}

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udpPC.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) == 0 {
				continue
			}
			// Send a stray reply with the wrong ID first for direct.example.com.
			if strings.EqualFold(req.Questions[0].Name.String(), "direct.example.com.") {
				stray := req
				stray.ID ^= 0xffff
				if pkt, err := buildReply(stray, false); err == nil {
					udpPC.WriteTo(pkt, addr)
				}
			}
			truncated := strings.EqualFold(req.Questions[0].Name.String(), "big.example.com.")
			if pkt, err := buildReply(req, truncated); err == nil {
				udpPC.WriteTo(pkt, addr)
			}
		}
	}()

	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				pkt := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
				if _, err := io.ReadFull(c, pkt); err != nil {
					return
				}
				var req dnsmessage.Message
				if err := req.Unpack(pkt); err != nil || len(req.Questions) == 0 {
					return
				}
				reply, err := buildReply(req, false)
				if err != nil {
					return
				}
				framed := make([]byte, 2+len(reply))
				binary.BigEndian.PutUint16(framed[:2], uint16(len(reply)))
				copy(framed[2:], reply)
				c.Write(framed)
			}(conn)
		}
	}()

	dialResolver := func(ctx context.Context, network string) (net.Conn, error) {
		var d net.Dialer
		if network == "tcp4" {
			return d.DialContext(ctx, "tcp4", tcpLn.Addr().String())
		}
		return d.DialContext(ctx, "udp4", udpPC.LocalAddr().String())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	for name, want := range map[string]string{
		"direct.example.com": "203.0.114.10",
		"alias.example.com":  "203.0.114.11",
		"big.example.com":    "203.0.114.12",
	} {
		addrs, _, err := lookupIPv4(ctx, name, dialResolver)
		if err != nil || len(addrs) != 1 || addrs[0].String() != want {
			t.Errorf("lookupIPv4(%q) = %v (%v), want [%s]", name, addrs, err, want)
		}
	}
	if addrs, _, err := lookupIPv4(ctx, "missing.example.com", dialResolver); err == nil {
		t.Errorf("lookupIPv4(missing) = %v, want error", addrs)
	}
}

// A probe DNS lookup falls back to TCP when UDP is refused or silently
// dropped, while a DNS-level error (such as NXDOMAIN) fails immediately
// without retrying over TCP.
func TestLookupIPv4FallsBackToTCPOnUDPTransportFailure(t *testing.T) {
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()

	var (
		mu       sync.Mutex
		tcpCalls int
	)
	go func() {
		for {
			conn, err := tcpLn.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			tcpCalls++
			mu.Unlock()
			go func(c net.Conn) {
				defer c.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(c, hdr[:]); err != nil {
					return
				}
				pkt := make([]byte, int(binary.BigEndian.Uint16(hdr[:])))
				if _, err := io.ReadFull(c, pkt); err != nil {
					return
				}
				var req dnsmessage.Message
				if err := req.Unpack(pkt); err != nil || len(req.Questions) == 0 {
					return
				}
				q := req.Questions[0]
				reply := dnsmessage.Message{
					Header: dnsmessage.Header{
						ID:               req.ID,
						Response:         true,
						RecursionDesired: true,
					},
					Questions: []dnsmessage.Question{q},
					Answers: []dnsmessage.Resource{{
						Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
						Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 114, 44}},
					}},
				}
				packed, err := reply.Pack()
				if err != nil {
					return
				}
				framed := make([]byte, 2+len(packed))
				binary.BigEndian.PutUint16(framed[:2], uint16(len(packed)))
				copy(framed[2:], packed)
				_, _ = c.Write(framed)
			}(conn)
		}
	}()

	// 1. UDP ECONNREFUSED falls back immediately to TCP.
	dialRefused := func(ctx context.Context, network string) (net.Conn, error) {
		if network == "udp4" {
			return nil, &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp4", tcpLn.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, _, err := lookupIPv4(ctx, "refused.example.com", dialRefused)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "203.0.114.44" {
		t.Fatalf("refused UDP fallback = %v (%v), want [203.0.114.44]", addrs, err)
	}

	// 2. Silently dropped UDP falls back to TCP after udpLookupTimeout.
	silentPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silentPC.Close()
	dialSilent := func(ctx context.Context, network string) (net.Conn, error) {
		var d net.Dialer
		if network == "udp4" {
			return d.DialContext(ctx, "udp4", silentPC.LocalAddr().String())
		}
		return d.DialContext(ctx, "tcp4", tcpLn.Addr().String())
	}
	start := time.Now()
	addrs, _, err = lookupIPv4(ctx, "silent.example.com", dialSilent)
	if err != nil || len(addrs) != 1 || addrs[0].String() != "203.0.114.44" {
		t.Fatalf("silent UDP fallback = %v (%v), want [203.0.114.44]", addrs, err)
	}
	if elapsed := time.Since(start); elapsed >= 4*time.Second {
		t.Fatalf("silent UDP fallback took %v, want < 4s", elapsed)
	}

	// 3. UDP NXDOMAIN fails immediately without falling back to TCP.
	nxPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer nxPC.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := nxPC.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) == 0 {
				continue
			}
			reply := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:               req.ID,
					Response:         true,
					RecursionDesired: true,
					RCode:            dnsmessage.RCodeNameError,
				},
				Questions: []dnsmessage.Question{req.Questions[0]},
			}
			if packed, err := reply.Pack(); err == nil {
				_, _ = nxPC.WriteTo(packed, addr)
			}
		}
	}()
	mu.Lock()
	beforeTCP := tcpCalls
	mu.Unlock()
	dialNX := func(ctx context.Context, network string) (net.Conn, error) {
		var d net.Dialer
		if network == "udp4" {
			return d.DialContext(ctx, "udp4", nxPC.LocalAddr().String())
		}
		return d.DialContext(ctx, "tcp4", tcpLn.Addr().String())
	}
	if addrs, _, err := lookupIPv4(ctx, "nxdomain.example.com", dialNX); err == nil {
		t.Fatalf("UDP NXDOMAIN gave %v, want error", addrs)
	}
	mu.Lock()
	afterTCP := tcpCalls
	mu.Unlock()
	if afterTCP != beforeTCP {
		t.Fatalf("UDP NXDOMAIN triggered %d TCP retries, want 0", afterTCP-beforeTCP)
	}
}

// Cached name lookups are scoped to (Interface, InterfaceChange): two
// stand-in Interfaces do not share entries, a recreated tunnel does not
// reuse stale stand-in mappings, and a background lookAgain is canceled
// and discarded when the Interface in use changes.
func TestNameCacheIsScopedToTheInterfaceInUse(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(1000, 0)
	answer := netip.MustParseAddr("198.18.0.10")
	lookups := 0
	var connected netip.AddrPort

	refreshStarted := make(chan context.Context, 1)
	releaseRefresh := make(chan struct{})
	blockRefresh := false

	d := &dialer{
		lookup: func(ctx context.Context, _ string) ([]netip.Addr, time.Duration, error) {
			mu.Lock()
			lookups++
			block := blockRefresh
			ans := answer
			mu.Unlock()
			if block {
				refreshStarted <- ctx
				<-releaseRefresh
				mu.Lock()
				ans = answer
				mu.Unlock()
			}
			return []netip.Addr{ans}, lookupEvery, nil
		},
		connect: func(_ context.Context, to netip.AddrPort) (net.Conn, error) {
			mu.Lock()
			connected = to
			mu.Unlock()
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		},
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	}

	dial := func(ctx context.Context) string {
		t.Helper()
		c, err := d.dial(ctx, "tcp", "probe.example.com:443")
		if err != nil {
			t.Fatalf("dial failed: %v", err)
		}
		c.Close()
		mu.Lock()
		defer mu.Unlock()
		return connected.Addr().String()
	}

	// Two stand-in Interfaces do not share cached stand-in entries.
	utun4 := ByInterface(ReachingStandIns(context.Background()), "utun4", 1)
	if got := dial(utun4); got != "198.18.0.10" {
		t.Fatalf("utun4 dialed %s, want 198.18.0.10", got)
	}
	mu.Lock()
	answer = netip.MustParseAddr("198.18.0.20")
	mu.Unlock()
	utun5 := ByInterface(ReachingStandIns(context.Background()), "utun5", 2)
	if got := dial(utun5); got != "198.18.0.20" {
		t.Errorf("utun5 reused utun4's stand-in address: dialed %s, want 198.18.0.20", got)
	}

	// Recreating the same stand-in Interface (InterfaceChange incremented)
	// discards stale stand-in mappings instead of reusing them for 60s.
	mu.Lock()
	answer = netip.MustParseAddr("198.18.0.30")
	mu.Unlock()
	utun5Again := ByInterface(ReachingStandIns(context.Background()), "utun5", 3)
	if got := dial(utun5Again); got != "198.18.0.30" {
		t.Errorf("recreated utun5 reused stale mapping: dialed %s, want 198.18.0.30", got)
	}

	// Trigger a background lookAgain on utun5 (change 3), then switch to
	// en0 (change 4) while lookAgain is still in flight. lookAgain's
	// context must be canceled and its late answer (en0's public IP) must
	// not poison future lookups.
	mu.Lock()
	now = now.Add(lookupEvery)
	blockRefresh = true
	mu.Unlock()

	if got := dial(utun5Again); got != "198.18.0.30" {
		t.Fatalf("dial triggering refresh connected to %s, want 198.18.0.30", got)
	}
	refreshCtx := <-refreshStarted

	// Interface changes to en0 (change 4); lookAgain resolves en0's public IP.
	mu.Lock()
	answer = netip.MustParseAddr("203.0.114.50")
	blockRefresh = false
	mu.Unlock()
	d.useInterface(interfaceScope{iface: "en0", change: 4})

	select {
	case <-refreshCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("background lookAgain was not canceled on interface change")
	}

	// Even if lookAgain finishes with en0's address after cancellation,
	// its result is discarded and cannot poison utun5 or en0.
	close(releaseRefresh)
	time.Sleep(20 * time.Millisecond)

	mu.Lock()
	answer = netip.MustParseAddr("198.18.0.40")
	mu.Unlock()
	utun5New := ByInterface(ReachingStandIns(context.Background()), "utun5", 5)
	if got := dial(utun5New); got != "198.18.0.40" {
		t.Errorf("after switch back to utun5, dialed %s (poisoned?), want 198.18.0.40", got)
	}
}

// Short DNS TTLs refresh sooner than lookupEvery, and entries whose
// refreshes keep failing expire once their hard deadline passes instead
// of being reused indefinitely.
func TestNameCacheHonorsTTLAndExpiresStaleEntries(t *testing.T) {
	var mu sync.Mutex
	now := time.Unix(2000, 0)
	found := netip.MustParseAddr("203.0.114.80")
	ttl := 15 * time.Second
	var fail error
	var connected netip.AddrPort
	d := &dialer{
		lookup: func(context.Context, string) ([]netip.Addr, time.Duration, error) {
			mu.Lock()
			defer mu.Unlock()
			if fail != nil {
				return nil, 0, fail
			}
			return []netip.Addr{found}, ttl, nil
		},
		connect: func(_ context.Context, to netip.AddrPort) (net.Conn, error) {
			mu.Lock()
			connected = to
			mu.Unlock()
			c1, c2 := net.Pipe()
			c2.Close()
			return c1, nil
		},
		now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
	}

	c, err := d.dial(context.Background(), "tcp", "short.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// After 15s (shorter than 60s lookupEvery), background refresh picks up the new address.
	mu.Lock()
	found = netip.MustParseAddr("203.0.114.82")
	now = now.Add(15 * time.Second)
	mu.Unlock()
	c, err = d.dial(context.Background(), "tcp", "short.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		c, err = d.dial(context.Background(), "tcp", "short.example.com:443")
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		mu.Lock()
		got := connected.Addr().String()
		mu.Unlock()
		if got == "203.0.114.82" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("short TTL (15s) did not refresh; still dialing %s", got)
		}
	}

	// Persistent refresh failure past hard expiry evicts the stale entry.
	mu.Lock()
	fail = errors.New("resolver unreachable")
	now = now.Add(maxNameAge + time.Second)
	mu.Unlock()
	if c, err := d.dial(context.Background(), "tcp", "short.example.com:443"); err == nil {
		c.Close()
		t.Fatal("stale cached address was reused past hard expiry")
	}
}
