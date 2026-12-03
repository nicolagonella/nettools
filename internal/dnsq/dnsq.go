// Package dnsq is a thin DNS client on top of miekg/dns that returns
// presentation-friendly results (used both by the API and by mailcheck).
package dnsq

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/idna"
)

// Record is a single resource record in presentation form.
// For TXT records Data is the concatenation of all character-strings.
type Record struct {
	Name string `json:"name"`
	Type string `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

// Result is the outcome of one query.
type Result struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Rcode     string   `json:"rcode"`
	AD        bool     `json:"ad"`
	Answer    []Record `json:"answer"`
	Authority []Record `json:"authority,omitempty"`
	Server    string   `json:"server"`
	RTTms     int64    `json:"rtt_ms"`
}

// Values returns the Data of the answer records of the given type
// (e.g. "TXT"), skipping CNAMEs and other records of the chain.
func (r *Result) Values(rrtype string) []string {
	var out []string
	for _, a := range r.Answer {
		if a.Type == rrtype {
			out = append(out, a.Data)
		}
	}
	return out
}

// Has reports whether the answer contains a record of the given type.
func (r *Result) Has(rrtype string) bool {
	for _, a := range r.Answer {
		if a.Type == rrtype {
			return true
		}
	}
	return false
}

// Resolver is what mailcheck needs; *Client implements it and tests fake it.
type Resolver interface {
	Query(ctx context.Context, name string, qtype uint16) (*Result, error)
}

// Client queries a recursive resolver (by default the local unbound).
type Client struct {
	Server  string // host:port
	Timeout time.Duration
}

func New(server string) *Client {
	return &Client{Server: server, Timeout: 5 * time.Second}
}

func (c *Client) Query(ctx context.Context, name string, qtype uint16) (*Result, error) {
	return c.QueryServer(ctx, c.Server, name, qtype)
}

// QueryServer sends a recursive query with the DO bit set to an arbitrary
// server, retrying over TCP when the UDP answer is truncated.
func (c *Client) QueryServer(ctx context.Context, server, name string, qtype uint16) (*Result, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	m.AuthenticatedData = true
	m.SetEdns0(4096, true)

	cl := &dns.Client{Net: "udp", Timeout: c.Timeout}
	resp, rtt, err := cl.ExchangeContext(ctx, m, server)
	if err == nil && resp.Truncated {
		cl.Net = "tcp"
		resp, rtt, err = cl.ExchangeContext(ctx, m, server)
	}
	if err != nil {
		return nil, fmt.Errorf("%s %s @%s: %w", name, TypeName(qtype), server, err)
	}
	return &Result{
		Name:      dns.Fqdn(name),
		Type:      TypeName(qtype),
		Rcode:     dns.RcodeToString[resp.Rcode],
		AD:        resp.AuthenticatedData,
		Answer:    convert(resp.Answer, qtype),
		Authority: convert(resp.Ns, qtype),
		Server:    server,
		RTTms:     rtt.Milliseconds(),
	}, nil
}

func convert(rrs []dns.RR, qtype uint16) []Record {
	out := make([]Record, 0, len(rrs))
	for _, rr := range rrs {
		h := rr.Header()
		// DO bit brings RRSIGs along: hide them unless explicitly asked for.
		if h.Rrtype == dns.TypeOPT || (h.Rrtype == dns.TypeRRSIG && qtype != dns.TypeRRSIG) {
			continue
		}
		out = append(out, Record{Name: h.Name, Type: TypeName(h.Rrtype), TTL: h.Ttl, Data: rdata(rr)})
	}
	return out
}

func rdata(rr dns.RR) string {
	if t, ok := rr.(*dns.TXT); ok {
		return strings.Join(t.Txt, "")
	}
	return strings.TrimSpace(strings.TrimPrefix(rr.String(), rr.Header().String()))
}

func TypeName(t uint16) string { return dns.TypeToString[t] }

// ParseType maps "mx", "TXT", ... to the numeric type.
func ParseType(s string) (uint16, bool) {
	t, ok := dns.StringToType[strings.ToUpper(strings.TrimSpace(s))]
	return t, ok
}

// ServerAddr turns "1.1.1.1", "2606:4700::1111" or "1.1.1.1:5353" into host:port.
func ServerAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return netip.AddrPortFrom(a, 53).String(), nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.String(), nil
	}
	return "", fmt.Errorf("resolver non valido: %q (serve un indirizzo IP)", s)
}

// NormalizeName trims, lowercases and IDNA-encodes a domain name and checks
// its syntax. Underscore labels (_dmarc, _domainkey, ...) are allowed.
func NormalizeName(s string) (string, error) {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if s == "" {
		return "", errors.New("nome vuoto")
	}
	if !isASCII(s) {
		a, err := idna.Lookup.ToASCII(s)
		if err != nil {
			return "", fmt.Errorf("nome non valido: %w", err)
		}
		s = a
	}
	s = strings.ToLower(s)
	if len(s) > 253 {
		return "", errors.New("nome troppo lungo")
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("nome non valido: %q", s)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '*') {
				return "", fmt.Errorf("carattere non valido %q in %q", r, s)
			}
		}
	}
	return s, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
