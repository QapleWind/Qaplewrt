package flowruntime

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/net/dns/dnsmessage"
	"homelab-policy-controller/internal/policy"
)

type Answer struct {
	Address string
	TTL     uint32
}

func Question(wire []byte) (dnsmessage.Message, string, error) {
	var q dnsmessage.Message
	if len(wire) > 4096 || q.Unpack(wire) != nil || q.Response || q.OpCode != 0 || len(q.Questions) != 1 || q.Questions[0].Class != dnsmessage.ClassINET {
		return q, "", fmt.Errorf("one bounded IN question required")
	}
	n, e := policy.NormalizeDomain(strings.TrimSuffix(q.Questions[0].Name.String(), "."))
	if e != nil {
		return q, "", e
	}
	q.Answers = nil
	q.Authorities = nil
	q.Additionals = nil
	return q, n, nil
}

// Evidence accepts only addresses on the answer's actual CNAME chain. TTL is
// bounded by every alias hop and final A; unrelated answers/additionals never
// grant network access. The reply's advertised TTL is capped to the same bound.
func Evidence(q dnsmessage.Message, wire []byte) (dnsmessage.Message, []Answer, []string, error) {
	var m dnsmessage.Message
	if len(wire) > 65535 || m.Unpack(wire) != nil || !m.Response || m.Truncated || m.OpCode != 0 || len(m.Questions) != 1 || m.ID != q.ID || m.Questions[0] != q.Questions[0] {
		return m, nil, nil, fmt.Errorf("DNS response does not match question")
	}
	m.Additionals = nil
	m.AuthenticData = false
	if m.RCode != dnsmessage.RCodeSuccess {
		m.Answers = nil
		return m, nil, nil, nil
	}
	name := strings.ToLower(q.Questions[0].Name.String())
	seen := map[string]bool{}
	ttl := uint32(MaxTTL)
	chain := []string{}
	for depth := 0; depth < 9; depth++ {
		if seen[name] {
			return m, nil, nil, fmt.Errorf("CNAME loop")
		}
		seen[name] = true
		chain = append(chain, strings.TrimSuffix(name, "."))
		next := ""
		for _, rr := range m.Answers {
			if (rr.Header.Type == dnsmessage.TypeA || rr.Header.Type == dnsmessage.TypeCNAME) && rr.Header.Class != dnsmessage.ClassINET {
				return m, nil, nil, fmt.Errorf("answer class mismatch")
			}
			if strings.ToLower(rr.Header.Name.String()) != name {
				continue
			}
			if c, ok := rr.Body.(*dnsmessage.CNAMEResource); ok {
				target := strings.ToLower(c.CNAME.String())
				if next != "" && next != target {
					return m, nil, nil, fmt.Errorf("ambiguous CNAME")
				}
				next = target
				if rr.Header.TTL < ttl {
					ttl = rr.Header.TTL
				}
			}
		}
		if next != "" {
			name = next
			continue
		}
		answers := []Answer{}
		kept := []dnsmessage.Resource{}
		for _, rr := range m.Answers {
			owner := strings.ToLower(rr.Header.Name.String())
			if c, ok := rr.Body.(*dnsmessage.CNAMEResource); ok && seen[owner] && seen[strings.ToLower(c.CNAME.String())] {
				kept = append(kept, rr)
			}
			if a, ok := rr.Body.(*dnsmessage.AResource); ok && owner == name {
				addr := netip.AddrFrom4(a.A)
				if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() {
					return m, nil, nil, fmt.Errorf("upstream address crosses local/protected boundary")
				}
				t := min(ttl, rr.Header.TTL)
				if t == 0 {
					return m, nil, nil, fmt.Errorf("zero TTL cannot acknowledge an installed binding")
				}
				answers = append(answers, Answer{Address: addr.String(), TTL: t})
				kept = append(kept, rr)
			}
		}
		if len(chain) > 1 && len(answers) == 0 {
			return m, nil, nil, fmt.Errorf("incomplete CNAME chain")
		}
		if len(answers) > 16 {
			return m, nil, nil, fmt.Errorf("answer capacity exceeded")
		}
		// One conservative TTL across all chain resources and A records.
		for _, a := range answers {
			ttl = min(ttl, a.TTL)
		}
		for i := range answers {
			answers[i].TTL = ttl
		}
		for i := range kept {
			kept[i].Header.TTL = min(kept[i].Header.TTL, ttl)
		}
		slices.SortFunc(answers, func(a, b Answer) int { return strings.Compare(a.Address, b.Address) })
		m.Answers = kept
		return m, answers, chain, nil
	}
	return m, nil, nil, fmt.Errorf("CNAME chain exceeds bound")
}
func Failure(q dnsmessage.Message, code dnsmessage.RCode) []byte {
	q.Header.Response = true
	q.Header.AuthenticData = false
	q.Header.RecursionAvailable = true
	q.Header.RCode = code
	q.Answers = nil
	q.Authorities = nil
	q.Additionals = nil
	b, _ := q.Pack()
	return b
}
