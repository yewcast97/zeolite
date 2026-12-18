package sandbox

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func packQuery(t *testing.T, msg dnsmessage.Message) []byte {
	t.Helper()
	b, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestPrepareNameQueryAllowsCleanStandardQueriesAndStripsExtraSections(t *testing.T) {
	for _, qtype := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
		raw := packQuery(t, dnsmessage.Message{
			Header: dnsmessage.Header{ID: 0x1234, RecursionDesired: true},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("example.com."),
				Type:  qtype,
				Class: dnsmessage.ClassINET,
			}},
			Additionals: []dnsmessage.Resource{{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("."),
					Type:  dnsmessage.TypeOPT,
					Class: 4096,
				},
				Body: &dnsmessage.OPTResource{
					Options: []dnsmessage.Option{{Code: 8, Data: []byte{0, 1, 24, 0, 198, 51, 101}}},
				},
			}},
		})

		clean, refused, meta, ok := PrepareNameQuery(raw)
		if !ok || refused != nil || len(clean) == 0 {
			t.Fatalf("type %v: ok=%v refused=%d clean=%d", qtype, ok, len(refused), len(clean))
		}
		var parsed dnsmessage.Message
		if err := parsed.Unpack(clean); err != nil {
			t.Fatalf("type %v: unpacking clean query: %v", qtype, err)
		}
		if parsed.Response || parsed.OpCode != 0 || !parsed.RecursionDesired {
			t.Errorf("type %v: unexpected header %+v", qtype, parsed.Header)
		}
		if parsed.ID != meta.UpstreamID() {
			t.Errorf("type %v: clean ID %#x != meta.UpstreamID %#x", qtype, parsed.ID, meta.UpstreamID())
		}
		if len(parsed.Questions) != 1 || parsed.Questions[0].Type != qtype || parsed.Questions[0].Class != dnsmessage.ClassINET {
			t.Errorf("type %v: questions = %+v", qtype, parsed.Questions)
		}
		if len(parsed.Answers) != 0 || len(parsed.Authorities) != 0 || len(parsed.Additionals) != 0 {
			t.Errorf("type %v: extra sections survived stripping: ans=%d auth=%d add=%d",
				qtype, len(parsed.Answers), len(parsed.Authorities), len(parsed.Additionals))
		}
	}
}

func TestPrepareNameQueryRefusesDisallowedQueriesAndDropsMalformed(t *testing.T) {
	disallowed := map[string]dnsmessage.Message{
		"CHAOS TXT id.server": {
			Header: dnsmessage.Header{ID: 0x1111, RecursionDesired: true},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("id.server."),
				Type:  dnsmessage.TypeTXT,
				Class: dnsmessage.ClassCHAOS,
			}},
		},
		"IN TXT myaddr": {
			Header: dnsmessage.Header{ID: 0x2222, RecursionDesired: true},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("o-o.myaddr.l.google.com."),
				Type:  dnsmessage.TypeTXT,
				Class: dnsmessage.ClassINET,
			}},
		},
		"IN CNAME": {
			Header: dnsmessage.Header{ID: 0x3334, RecursionDesired: true},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("example.com."),
				Type:  dnsmessage.TypeCNAME,
				Class: dnsmessage.ClassINET,
			}},
		},
		"IN ANY": {
			Header: dnsmessage.Header{ID: 0x3333, RecursionDesired: true},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("example.com."),
				Type:  dnsmessage.TypeALL,
				Class: dnsmessage.ClassINET,
			}},
		},
		"IN PTR": {
			Header: dnsmessage.Header{ID: 0x4444, RecursionDesired: true},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("1.1.1.1.in-addr.arpa."),
				Type:  dnsmessage.TypePTR,
				Class: dnsmessage.ClassINET,
			}},
		},
		"IN A under in-addr.arpa": {
			Header: dnsmessage.Header{ID: 0x5555, RecursionDesired: true},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("1.1.1.1.in-addr.arpa."),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			}},
		},
		"IN A under ip6.arpa": {
			Header: dnsmessage.Header{ID: 0x5556, RecursionDesired: true},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("1.0.0.0.ip6.arpa."),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			}},
		},
		"multiple questions": {
			Header: dnsmessage.Header{ID: 0x6666, RecursionDesired: true},
			Questions: []dnsmessage.Question{
				{Name: dnsmessage.MustNewName("a.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
				{Name: dnsmessage.MustNewName("b.example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET},
			},
		},
		"non-zero opcode": {
			Header: dnsmessage.Header{ID: 0x7777, OpCode: 2},
			Questions: []dnsmessage.Question{{
				Name:  dnsmessage.MustNewName("example.com."),
				Type:  dnsmessage.TypeA,
				Class: dnsmessage.ClassINET,
			}},
		},
	}

	for name, msg := range disallowed {
		clean, refused, _, ok := PrepareNameQuery(packQuery(t, msg))
		if !ok || clean != nil || len(refused) == 0 {
			t.Errorf("%s: ok=%v clean=%d refused=%d, want local REFUSED", name, ok, len(clean), len(refused))
			continue
		}
		var parsed dnsmessage.Message
		if err := parsed.Unpack(refused); err != nil {
			t.Errorf("%s: unpacking refused reply: %v", name, err)
			continue
		}
		if !parsed.Response || parsed.ID != msg.ID || parsed.RCode != dnsmessage.RCodeRefused {
			t.Errorf("%s: refused header = %+v, want Response ID=%#x RCode=REFUSED", name, parsed.Header, msg.ID)
		}
	}

	// Malformed payloads and DNS responses pretending to be queries are dropped silently.
	resp := packQuery(t, dnsmessage.Message{
		Header: dnsmessage.Header{ID: 0x8888, Response: true},
		Questions: []dnsmessage.Question{{
			Name:  dnsmessage.MustNewName("example.com."),
			Type:  dnsmessage.TypeA,
			Class: dnsmessage.ClassINET,
		}},
	})
	for what, raw := range map[string][]byte{
		"plain text":  []byte("a query"),
		"empty":       nil,
		"short bytes": []byte{1, 2, 3},
		"response":    resp,
	} {
		clean, refused, _, ok := PrepareNameQuery(raw)
		if ok || clean != nil || refused != nil {
			t.Errorf("%s: ok=%v clean=%d refused=%d, want silent drop", what, ok, len(clean), len(refused))
		}
	}
}

func TestRebuildNameReplyFiltersAddressesAndHandlesTruncation(t *testing.T) {
	q := dnsmessage.Question{
		Name:  dnsmessage.MustNewName("example.com."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}
	raw := packQuery(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0xabcd, RecursionDesired: true},
		Questions: []dnsmessage.Question{q},
	})
	_, _, meta, ok := PrepareNameQuery(raw)
	if !ok {
		t.Fatal("PrepareNameQuery failed")
	}

	upstreamReply := packQuery(t, dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 meta.UpstreamID(),
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: true,
		},
		Questions: []dnsmessage.Question{q},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{198, 18, 0, 13}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 113, 10}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{203, 0, 114, 10}},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeTXT, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.TXTResource{TXT: []string{"sneaky"}},
			},
		},
		Additionals: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: 4096},
			Body:   &dnsmessage.OPTResource{},
		}},
	})

	// Without stand-in addresses: only 203.0.114.10 survives; documentation, private, TXT and OPT are stripped.
	rebuilt, ok := RebuildNameReply(meta, upstreamReply, false, 512)
	if !ok {
		t.Fatal("RebuildNameReply failed")
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(rebuilt); err != nil {
		t.Fatal(err)
	}
	if parsed.ID != 0xabcd || !parsed.Response || len(parsed.Additionals) != 0 {
		t.Fatalf("unexpected header/additionals: %+v / %d", parsed.Header, len(parsed.Additionals))
	}
	if len(parsed.Answers) != 1 {
		t.Fatalf("answers without stand-ins = %d, want 1", len(parsed.Answers))
	}
	if a := parsed.Answers[0].Body.(*dnsmessage.AResource).A; a != [4]byte{203, 0, 114, 10} {
		t.Errorf("kept answer = %v, want 203.0.114.10", a)
	}

	// With stand-in addresses enabled: 198.18.0.13 and 203.0.114.10 survive, 127.0.0.1 and 203.0.113.10 are dropped.
	rebuiltStandIn, ok := RebuildNameReply(meta, upstreamReply, true, 512)
	if !ok {
		t.Fatal("RebuildNameReply with stand-ins failed")
	}
	var parsedStandIn dnsmessage.Message
	if err := parsedStandIn.Unpack(rebuiltStandIn); err != nil {
		t.Fatal(err)
	}
	if len(parsedStandIn.Answers) != 2 {
		t.Fatalf("answers with stand-ins = %d, want 2", len(parsedStandIn.Answers))
	}

	// Mismatched upstream transaction ID is rejected.
	wrongID := packQuery(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: meta.UpstreamID() ^ 1, Response: true},
		Questions: []dnsmessage.Question{q},
	})
	if _, ok := RebuildNameReply(meta, wrongID, false, 512); ok {
		t.Error("accepted reply with mismatched upstream transaction ID")
	}

	// Exceeding maxBytes produces a clean truncated header for TCP retry.
	trunc, ok := RebuildNameReply(meta, upstreamReply, false, 32)
	if !ok {
		t.Fatal("RebuildNameReply truncation failed")
	}
	var parsedTrunc dnsmessage.Message
	if err := parsedTrunc.Unpack(trunc); err != nil {
		t.Fatal(err)
	}
	if !parsedTrunc.Truncated || parsedTrunc.ID != 0xabcd || len(parsedTrunc.Answers) != 0 {
		t.Errorf("truncated reply = %+v (answers=%d)", parsedTrunc.Header, len(parsedTrunc.Answers))
	}

	// TruncatedReply matches TC=1 responses with the right upstream ID and question.
	tcReply := packQuery(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: meta.UpstreamID(), Response: true, Truncated: true},
		Questions: []dnsmessage.Question{q},
	})
	if !meta.TruncatedReply(tcReply) {
		t.Error("TruncatedReply returned false for matching TC=1 reply")
	}
	if meta.TruncatedReply(upstreamReply) {
		t.Error("TruncatedReply returned true for non-truncated reply")
	}
	wrongTC := packQuery(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: meta.UpstreamID() ^ 1, Response: true, Truncated: true},
		Questions: []dnsmessage.Question{q},
	})
	if meta.TruncatedReply(wrongTC) {
		t.Error("TruncatedReply returned true for mismatched transaction ID")
	}
}

func TestRebuildNameReplyFiltersPrivateAAAACNAMEAndSOA(t *testing.T) {
	// 1. AAAA reply mixes non-public/IPv4-mapped IPv6 addresses with one public IPv6.
	qAAAA := dnsmessage.Question{
		Name:  dnsmessage.MustNewName("dual.example.com."),
		Type:  dnsmessage.TypeAAAA,
		Class: dnsmessage.ClassINET,
	}
	_, _, metaAAAA, ok := PrepareNameQuery(packQuery(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x1122, RecursionDesired: true},
		Questions: []dnsmessage.Question{qAAAA},
	}))
	if !ok {
		t.Fatal("PrepareNameQuery AAAA failed")
	}
	publicV6 := [16]byte{0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11}
	nonPublicV6 := [][16]byte{
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},                         // ::1
		{0xfd, 0x12, 0x34, 0x56, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},             // ULA fc00::/7
		{0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},                   // link-local fe80::/10
		{0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1},            // NAT64 64:ff9b::/96
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 1},               // ::ffff:192.168.1.1
		{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 114, 10},              // ::ffff:203.0.114.10
		{0x20, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},             // Teredo 2001::/32
		{0x20, 0x02, 0xc0, 0xa8, 0x01, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},       // 6to4 2002::/16
	}
	var aaaaAnswers []dnsmessage.Resource
	for _, ip := range nonPublicV6 {
		aaaaAnswers = append(aaaaAnswers, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: qAAAA.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
			Body:   &dnsmessage.AAAAResource{AAAA: ip},
		})
	}
	aaaaAnswers = append(aaaaAnswers, dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: qAAAA.Name, Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.AAAAResource{AAAA: publicV6},
	})
	soa := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("corp.internal."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60},
		Body: &dnsmessage.SOAResource{
			NS:   dnsmessage.MustNewName("ns1.corp.internal."),
			MBox: dnsmessage.MustNewName("hostmaster.corp.internal."),
		},
	}
	rawAAAA := packQuery(t, dnsmessage.Message{
		Header:      dnsmessage.Header{ID: metaAAAA.UpstreamID(), Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions:   []dnsmessage.Question{qAAAA},
		Answers:     aaaaAnswers,
		Authorities: []dnsmessage.Resource{soa},
	})
	rebuilt, ok := RebuildNameReply(metaAAAA, rawAAAA, true, 512)
	if !ok {
		t.Fatal("RebuildNameReply AAAA failed")
	}
	var parsed dnsmessage.Message
	if err := parsed.Unpack(rebuilt); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Answers) != 1 {
		t.Fatalf("kept AAAA answers = %d, want 1", len(parsed.Answers))
	}
	if got := parsed.Answers[0].Body.(*dnsmessage.AAAAResource).AAAA; got != publicV6 {
		t.Errorf("kept AAAA = %x, want %x", got, publicV6)
	}
	if len(parsed.Authorities) != 0 {
		t.Errorf("positive reply kept %d SOA authorities, want 0", len(parsed.Authorities))
	}

	// 2. All addresses stripped: leading internal CNAME and SOA are stripped too
	// while keeping RCodeSuccess (clean NODATA so dual-stack resolvers do not abort).
	qA := dnsmessage.Question{
		Name:  dnsmessage.MustNewName("alias.corp.internal."),
		Type:  dnsmessage.TypeA,
		Class: dnsmessage.ClassINET,
	}
	_, _, metaA, ok := PrepareNameQuery(packQuery(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 0x3344, RecursionDesired: true},
		Questions: []dnsmessage.Question{qA},
	}))
	if !ok {
		t.Fatal("PrepareNameQuery A failed")
	}
	rawPrivate := packQuery(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: metaA.UpstreamID(), Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{qA},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: qA.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("db-01.corp.internal.")},
			},
			{
				Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("db-01.corp.internal."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.AResource{A: [4]byte{10, 0, 0, 5}},
			},
		},
		Authorities: []dnsmessage.Resource{soa},
	})
	rebuiltPrivate, ok := RebuildNameReply(metaA, rawPrivate, false, 512)
	if !ok {
		t.Fatal("RebuildNameReply private A failed")
	}
	var parsedPrivate dnsmessage.Message
	if err := parsedPrivate.Unpack(rebuiltPrivate); err != nil {
		t.Fatal(err)
	}
	if parsedPrivate.RCode != dnsmessage.RCodeSuccess || len(parsedPrivate.Answers) != 0 || len(parsedPrivate.Authorities) != 0 {
		t.Errorf("stripped private reply = RCode:%v answers:%d auth:%d, want NOERROR 0 0",
			parsedPrivate.RCode, len(parsedPrivate.Answers), len(parsedPrivate.Authorities))
	}

	// 2b. AAAA NODATA carrying only an internal CNAME chain (no AAAA records)
	// and an internal SOA authority strips both CNAME and SOA.
	rawNodataCNAME := packQuery(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: metaAAAA.UpstreamID(), Response: true, RecursionDesired: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{qAAAA},
		Answers: []dnsmessage.Resource{
			{
				Header: dnsmessage.ResourceHeader{Name: qAAAA.Name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: 60},
				Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("db-01.corp.internal.")},
			},
		},
		Authorities: []dnsmessage.Resource{soa},
	})
	rebuiltNodataCNAME, ok := RebuildNameReply(metaAAAA, rawNodataCNAME, false, 512)
	if !ok {
		t.Fatal("RebuildNameReply AAAA NODATA CNAME failed")
	}
	var parsedNodataCNAME dnsmessage.Message
	if err := parsedNodataCNAME.Unpack(rebuiltNodataCNAME); err != nil {
		t.Fatal(err)
	}
	if parsedNodataCNAME.RCode != dnsmessage.RCodeSuccess || len(parsedNodataCNAME.Answers) != 0 || len(parsedNodataCNAME.Authorities) != 0 {
		t.Errorf("AAAA NODATA CNAME reply = RCode:%v answers:%d auth:%d, want NOERROR 0 0",
			parsedNodataCNAME.RCode, len(parsedNodataCNAME.Answers), len(parsedNodataCNAME.Authorities))
	}

	// 3. Negative reply (NXDOMAIN) strips internal IN SOA authority records too.
	rawNeg := packQuery(t, dnsmessage.Message{
		Header:      dnsmessage.Header{ID: metaA.UpstreamID(), Response: true, RCode: dnsmessage.RCodeNameError, RecursionDesired: true, RecursionAvailable: true},
		Questions:   []dnsmessage.Question{qA},
		Authorities: []dnsmessage.Resource{soa},
	})
	rebuiltNeg, ok := RebuildNameReply(metaA, rawNeg, false, 512)
	if !ok {
		t.Fatal("RebuildNameReply NXDOMAIN failed")
	}
	var parsedNeg dnsmessage.Message
	if err := parsedNeg.Unpack(rebuiltNeg); err != nil {
		t.Fatal(err)
	}
	if parsedNeg.RCode != dnsmessage.RCodeNameError || len(parsedNeg.Authorities) != 0 {
		t.Errorf("negative reply = RCode:%v auth:%d, want NXDOMAIN with 0 authorities", parsedNeg.RCode, len(parsedNeg.Authorities))
	}

	// 4. Malformed upstream replies with non-zero OpCode or Truncated=true are rejected.
	for name, hdr := range map[string]dnsmessage.Header{
		"non-zero opcode": {ID: metaA.UpstreamID(), Response: true, OpCode: 2},
		"truncated TCP":   {ID: metaA.UpstreamID(), Response: true, Truncated: true},
	} {
		rawBad := packQuery(t, dnsmessage.Message{Header: hdr, Questions: []dnsmessage.Question{qA}})
		if _, ok := RebuildNameReply(metaA, rawBad, false, 512); ok {
			t.Errorf("%s: RebuildNameReply accepted invalid upstream header", name)
		}
	}
}
