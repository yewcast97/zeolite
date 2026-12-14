package sandbox

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// NameQuery identifies one validated name query carried on behalf of a
// sandbox so its upstream reply can be matched and rebuilt cleanly for
// the caller.
type NameQuery struct {
	clientID   uint16
	upstreamID uint16
	question   dnsmessage.Question
}

// UpstreamID returns the randomized DNS transaction ID placed on the
// rebuilt upstream query.
func (q NameQuery) UpstreamID() uint16 { return q.upstreamID }

// TruncatedReply reports whether rawReply is a matching DNS response for
// q with the Truncated (TC) bit set, signaling that the caller should
// retry the query over TCP.
func (q NameQuery) TruncatedReply(rawReply []byte) bool {
	var p dnsmessage.Parser
	rhdr, err := p.Start(rawReply)
	if err != nil || !rhdr.Response || rhdr.ID != q.upstreamID || rhdr.OpCode != 0 || !rhdr.Truncated {
		return false
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 ||
		qs[0].Type != q.question.Type ||
		qs[0].Class != q.question.Class ||
		!strings.EqualFold(qs[0].Name.String(), q.question.Name.String()) {
		return false
	}
	return true
}

// isReverseLookup reports whether name falls under the IPv4 or IPv6
// reverse-lookup trees.
func isReverseLookup(name string) bool {
	lower := strings.ToLower(strings.TrimSuffix(name, "."))
	return lower == "in-addr.arpa" || strings.HasSuffix(lower, ".in-addr.arpa") ||
		lower == "ip6.arpa" || strings.HasSuffix(lower, ".ip6.arpa")
}

// allowedQuestion reports whether a parsed DNS query header and its
// questions are permitted to leave for the Resolver.
func allowedQuestion(hdr dnsmessage.Header, qs []dnsmessage.Question) bool {
	if hdr.OpCode != 0 || hdr.Truncated || len(qs) != 1 {
		return false
	}
	q := qs[0]
	if q.Class != dnsmessage.ClassINET {
		return false
	}
	switch q.Type {
	case dnsmessage.TypeA, dnsmessage.TypeAAAA, dnsmessage.TypeCNAME:
	default:
		return false
	}
	if isReverseLookup(q.Name.String()) {
		return false
	}
	return true
}

// PrepareNameQuery parses a raw DNS query from a sandbox, checks it
// against the allowed standard internet query types, strips all client
// answers, authorities, and additionals (including EDNS0 options), and
// rebuilds a clean query with a randomized upstream transaction ID.
//
// Return semantics:
//   - ok == false: raw is not a valid DNS query packet and must be dropped silently.
//   - ok == true && refusedReply != nil: raw is a valid DNS query outside
//     the allowlist (e.g. CHAOS, TXT, ANY, PTR, reverse-lookup zone, or
//     multi-question) and refusedReply should be returned locally without
//     contacting the Resolver.
//   - ok == true && cleanQuery != nil: cleanQuery is ready to send to the
//     Resolver and matched against meta in RebuildNameReply.
func PrepareNameQuery(raw []byte) (cleanQuery, refusedReply []byte, meta NameQuery, ok bool) {
	var p dnsmessage.Parser
	hdr, err := p.Start(raw)
	if err != nil || hdr.Response {
		return nil, nil, NameQuery{}, false
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) == 0 {
		return nil, nil, NameQuery{}, false
	}
	if !allowedQuestion(hdr, qs) {
		reply := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:               hdr.ID,
				Response:         true,
				OpCode:           hdr.OpCode,
				RecursionDesired: hdr.RecursionDesired,
				RCode:            dnsmessage.RCodeRefused,
			},
		}
		if hdr.OpCode == 0 && !hdr.Truncated {
			reply.Questions = qs[:1]
		}
		packed, packErr := reply.Pack()
		if packErr != nil {
			return nil, nil, NameQuery{}, false
		}
		return nil, packed, NameQuery{}, true
	}

	var idBytes [2]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, nil, NameQuery{}, false
	}
	upstreamID := binary.BigEndian.Uint16(idBytes[:])
	clean := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:               upstreamID,
			RecursionDesired: true,
		},
		Questions: []dnsmessage.Question{qs[0]},
	}
	packed, err := clean.Pack()
	if err != nil {
		return nil, nil, NameQuery{}, false
	}
	meta = NameQuery{
		clientID:   hdr.ID,
		upstreamID: upstreamID,
		question:   qs[0],
	}
	return packed, nil, meta, true
}

// RebuildNameReply validates an upstream reply from the Resolver
// against meta and rebuilds a clean DNS response with the caller's
// original transaction ID. Non-public A records are removed unless
// standIns permits 198.18.0.0/15 stand-in addresses; non-public and
// IPv4-mapped AAAA records are always removed. If all address records
// in a reply were removed, leading CNAME chains and SOA authorities are
// stripped too. Extra sections other than IN SOA negative-caching
// authorities on genuine negative replies are stripped. When maxBytes > 0
// and the rebuilt reply exceeds maxBytes, a clean truncated reply is
// returned so the caller retries over TCP.
func RebuildNameReply(meta NameQuery, rawReply []byte, standIns bool, maxBytes int) ([]byte, bool) {
	var p dnsmessage.Parser
	rhdr, err := p.Start(rawReply)
	if err != nil || !rhdr.Response || rhdr.ID != meta.upstreamID || rhdr.OpCode != 0 || rhdr.Truncated {
		return nil, false
	}
	qs, err := p.AllQuestions()
	if err != nil || len(qs) != 1 ||
		qs[0].Type != meta.question.Type ||
		qs[0].Class != meta.question.Class ||
		!strings.EqualFold(qs[0].Name.String(), meta.question.Name.String()) {
		return nil, false
	}
	switch rhdr.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeFormatError, dnsmessage.RCodeServerFailure,
		dnsmessage.RCodeNameError, dnsmessage.RCodeNotImplemented, dnsmessage.RCodeRefused:
	default:
		return nil, false
	}

	var answers []dnsmessage.Resource
	hadAddr := false
	keptAddr := 0
	for {
		ah, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false
		}
		if ah.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return nil, false
			}
			continue
		}
		switch ah.Type {
		case dnsmessage.TypeA:
			r, err := p.AResource()
			if err != nil {
				return nil, false
			}
			hadAddr = true
			if !CarriesTo(netip.AddrFrom4(r.A), standIns) {
				continue
			}
			keptAddr++
			answers = append(answers, dnsmessage.Resource{
				Header: ah,
				Body:   &dnsmessage.AResource{A: r.A},
			})
		case dnsmessage.TypeAAAA:
			r, err := p.AAAAResource()
			if err != nil {
				return nil, false
			}
			hadAddr = true
			addr := netip.AddrFrom16(r.AAAA)
			if addr.Is4In6() || !PublicAddress(addr) {
				continue
			}
			keptAddr++
			answers = append(answers, dnsmessage.Resource{
				Header: ah,
				Body:   &dnsmessage.AAAAResource{AAAA: r.AAAA},
			})
		case dnsmessage.TypeCNAME:
			r, err := p.CNAMEResource()
			if err != nil {
				return nil, false
			}
			answers = append(answers, dnsmessage.Resource{
				Header: ah,
				Body:   &dnsmessage.CNAMEResource{CNAME: r.CNAME},
			})
		default:
			if err := p.SkipAnswer(); err != nil {
				return nil, false
			}
		}
	}
	if hadAddr && keptAddr == 0 {
		answers = nil
	}

	var authorities []dnsmessage.Resource
	keepSOA := len(answers) == 0 && !hadAddr
	for {
		ah, err := p.AuthorityHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return nil, false
		}
		if keepSOA && ah.Class == dnsmessage.ClassINET && ah.Type == dnsmessage.TypeSOA {
			r, err := p.SOAResource()
			if err != nil {
				return nil, false
			}
			authorities = append(authorities, dnsmessage.Resource{
				Header: ah,
				Body:   &r,
			})
			continue
		}
		if err := p.SkipAuthority(); err != nil {
			return nil, false
		}
	}

	out := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:                 meta.clientID,
			Response:           true,
			RecursionDesired:   true,
			RecursionAvailable: rhdr.RecursionAvailable,
			RCode:              rhdr.RCode,
		},
		Questions:   []dnsmessage.Question{meta.question},
		Answers:     answers,
		Authorities: authorities,
	}
	packed, err := out.Pack()
	if err != nil {
		return nil, false
	}
	if maxBytes > 0 && len(packed) > maxBytes {
		trunc := dnsmessage.Message{
			Header: dnsmessage.Header{
				ID:                 meta.clientID,
				Response:           true,
				Truncated:          true,
				RecursionDesired:   true,
				RecursionAvailable: rhdr.RecursionAvailable,
				RCode:              rhdr.RCode,
			},
			Questions: []dnsmessage.Question{meta.question},
		}
		packed, err = trunc.Pack()
		if err != nil {
			return nil, false
		}
	}
	return packed, true
}
