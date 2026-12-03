package zonecheck

import (
	"context"
	"crypto"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/report"
)

// fakeDNS answers from a map keyed by "fqdn|TYPE"; unknown names are NXDOMAIN.
// Authority holds SOA records returned with NOERROR/NODATA answers.
type fakeDNS struct {
	ans  map[string][]dnsq.Record
	auth map[string][]dnsq.Record
	ad   bool
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{ans: map[string][]dnsq.Record{}, auth: map[string][]dnsq.Record{}}
}

func (f *fakeDNS) add(name, typ string, data ...string) *fakeDNS {
	fq := strings.ToLower(dns.Fqdn(name))
	for _, d := range data {
		f.ans[fq+"|"+typ] = append(f.ans[fq+"|"+typ], dnsq.Record{Name: fq, Type: typ, TTL: 300, Data: d})
	}
	return f
}

func (f *fakeDNS) Query(_ context.Context, name string, qtype uint16) (*dnsq.Result, error) {
	fq := strings.ToLower(dns.Fqdn(name))
	key := fq + "|" + dns.TypeToString[qtype]
	res := &dnsq.Result{Name: fq, Type: dns.TypeToString[qtype], Rcode: "NOERROR", Answer: f.ans[key], AD: f.ad}
	if a, ok := f.auth[fq]; ok && len(res.Answer) == 0 {
		res.Authority = a
	} else if _, ok := f.ans[key]; !ok {
		res.Rcode = "NXDOMAIN"
	}
	return res, nil
}

// fakeNet routes direct queries to per-server handlers.
type fakeNet map[string]func(q dns.Question) *dns.Msg

func (f fakeNet) exchange(_ context.Context, server string, m *dns.Msg) (*dns.Msg, time.Duration, error) {
	h, ok := f[server]
	if !ok {
		return nil, 0, errors.New("timeout")
	}
	r := h(m.Question[0])
	r.SetReply(m)
	return r, 10 * time.Millisecond, nil
}

func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return r
}

type signer struct {
	key  *dns.DNSKEY
	priv crypto.Signer
}

func newSigner(t *testing.T, zone string, flags uint16) *signer {
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: flags, Protocol: 3, Algorithm: dns.ECDSAP256SHA256}
	p, err := k.Generate(256)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{k, p.(crypto.Signer)}
}

func (s *signer) sign(t *testing.T, set []dns.RR, exp time.Time) *dns.RRSIG {
	sig := &dns.RRSIG{Algorithm: s.key.Algorithm, KeyTag: s.key.KeyTag(), SignerName: s.key.Hdr.Name,
		Inception: uint32(time.Now().Add(-30 * 24 * time.Hour).Unix()), Expiration: uint32(exp.Unix())}
	if err := sig.Sign(s.priv, set); err != nil {
		t.Fatal(err)
	}
	return sig
}

type scenario struct {
	dns     *fakeDNS
	net     fakeNet
	openXFR map[string]bool
}

func (sc *scenario) checker() *Checker {
	return &Checker{
		DNS:      sc.dns,
		Exchange: sc.net.exchange,
		Transfer: func(_ context.Context, server, _ string) (int, error) {
			if sc.openXFR[server] {
				return 42, nil
			}
			return 0, errors.New("REFUSED")
		},
		IPv6: func() bool { return false },
		Now:  time.Now,
	}
}

const soaText = "example.com. 3600 IN SOA ns1.example.com. hostmaster.example.com. %d 7200 3600 1209600 3600"

// baseScenario: example.com delegated from com. to ns1.example.com (glue)
// and ns2.other.net; signed with one KSK and a matching SHA-256 DS.
func baseScenario(t *testing.T, sigExp time.Time) *scenario {
	zone := "example.com."
	ksk := newSigner(t, zone, 257)
	ds := ksk.key.ToDS(dns.SHA256)

	d := newFakeDNS()
	d.add("example.com", "SOA", "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600")
	d.add("com", "SOA", "a.gtld.test. nstld.test. 1 1800 900 604800 86400")
	d.add("com", "NS", "a.gtld.test.")
	d.add("a.gtld.test", "A", "9.9.9.1")
	d.add("example.com", "NS", "ns1.example.com.", "ns2.other.net.")
	d.add("ns1.example.com", "A", "8.0.0.1")
	d.add("ns2.other.net", "A", "8.1.0.1")
	d.add("ns2.other.net", "AAAA", "2a00:1::1")

	parent := func(q dns.Question) *dns.Msg {
		m := new(dns.Msg)
		switch q.Qtype {
		case dns.TypeNS:
			m.Ns = []dns.RR{rr("example.com. 172800 IN NS ns1.example.com."), rr("example.com. 172800 IN NS ns2.other.net.")}
			m.Extra = []dns.RR{rr("ns1.example.com. 172800 IN A 8.0.0.1")}
		case dns.TypeDS:
			m.Authoritative = true
			m.Answer = []dns.RR{ds}
		}
		return m
	}
	auth := func(serial uint32, recursion bool) func(q dns.Question) *dns.Msg {
		soa := rr(strings.ReplaceAll(soaText, "%d", strconv.FormatUint(uint64(serial), 10)))
		keySig := ksk.sign(t, []dns.RR{ksk.key}, sigExp)
		soaSig := ksk.sign(t, []dns.RR{soa}, sigExp)
		return func(q dns.Question) *dns.Msg {
			m := new(dns.Msg)
			if !dns.IsSubDomain(zone, q.Name) {
				if recursion {
					m.RecursionAvailable = true
					m.Answer = []dns.RR{rr(q.Name + " 60 IN A 192.0.2.1")}
				} else {
					m.Rcode = dns.RcodeRefused
				}
				return m
			}
			m.Authoritative = true
			switch {
			case q.Name != zone:
				m.Rcode = dns.RcodeNameError
				m.Ns = []dns.RR{soa, rr("example.com. 3600 IN NSEC3 1 0 10 ABCD 0123456789ABCDEF NS SOA")}
			case q.Qtype == dns.TypeSOA:
				m.Answer = []dns.RR{soa, soaSig}
			case q.Qtype == dns.TypeNS:
				m.Answer = []dns.RR{rr("example.com. 3600 IN NS ns1.example.com."), rr("example.com. 3600 IN NS ns2.other.net.")}
			case q.Qtype == dns.TypeDNSKEY:
				m.Answer = []dns.RR{ksk.key, keySig}
			}
			return m
		}
	}
	return &scenario{
		dns: d,
		net: fakeNet{
			"9.9.9.1:53": parent,
			"8.0.0.1:53": auth(2024010101, false),
			"8.1.0.1:53": auth(2024010101, false),
		},
		openXFR: map[string]bool{},
	}
}

func sec(r *Report, id string) *report.Section {
	for _, s := range r.Sections {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func has(s *report.Section, st report.Status, substr string) bool {
	for _, f := range s.Findings {
		if f.Status == st && strings.Contains(f.Message, substr) {
			return true
		}
	}
	return false
}

func dump(s *report.Section) string {
	var b strings.Builder
	for _, f := range s.Findings {
		b.WriteString(string(f.Status) + ": " + f.Message + "\n")
	}
	return b.String()
}

func run(t *testing.T, sc *scenario, domain string) *Report {
	t.Helper()
	r, err := sc.checker().Check(context.Background(), domain)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHealthyZone(t *testing.T) {
	sc := baseScenario(t, time.Now().Add(30*24*time.Hour))
	r := run(t, sc, "example.com")
	if r.ParentZone != "com" || r.Zone != "example.com" {
		t.Fatalf("zone %q parent %q", r.Zone, r.ParentZone)
	}
	for _, id := range []string{"delega", "server", "soa", "axfr"} {
		if s := sec(r, id); s.Status != report.StatusOK {
			t.Errorf("%s: status %s\n%s", id, s.Status, dump(s))
		}
	}
	srv := sec(r, "server")
	if !has(srv, report.StatusInfo, "IPv6 non interrogati") {
		t.Errorf("IPv6 address should be skipped as info:\n%s", dump(srv))
	}
	ds := sec(r, "dnssec")
	if ds.Status != report.StatusOK && ds.Status != report.StatusInfo {
		t.Errorf("dnssec: %s\n%s", ds.Status, dump(ds))
	}
	for _, want := range []string{"DS nella zona padre corrispondente", "Firma del DNSKEY verificata", "Firma del SOA verificata"} {
		if !has(ds, report.StatusOK, want) {
			t.Errorf("dnssec missing %q:\n%s", want, dump(ds))
		}
	}
	if !has(ds, report.StatusInfo, "10 iterazioni") {
		t.Errorf("NSEC3 iterations not reported:\n%s", dump(ds))
	}
	if s := sec(r, "rete"); !has(s, report.StatusOK, "3 reti diverse") {
		t.Errorf("rete:\n%s", dump(s))
	}
}

func TestProblems(t *testing.T) {
	sc := baseScenario(t, time.Now().Add(2*24*time.Hour))
	// Second server: different serial, open recursion, open AXFR.
	sc.net["8.1.0.1:53"] = func() func(q dns.Question) *dns.Msg {
		orig := sc.net["8.0.0.1:53"]
		return func(q dns.Question) *dns.Msg {
			m := orig(q)
			if q.Qtype == dns.TypeSOA && q.Name == "example.com." && len(m.Answer) > 0 {
				m.Answer = []dns.RR{rr(strings.ReplaceAll(soaText, "%d", "2024010102"))}
			}
			if !dns.IsSubDomain("example.com.", q.Name) {
				m = new(dns.Msg)
				m.RecursionAvailable = true
				m.Answer = []dns.RR{rr(q.Name + " 60 IN A 192.0.2.1")}
			}
			return m
		}
	}()
	sc.openXFR["8.1.0.1:53"] = true

	r := run(t, sc, "example.com")
	if s := sec(r, "soa"); !has(s, report.StatusWarn, "Seriali SOA diversi") {
		t.Errorf("soa:\n%s", dump(s))
	}
	if s := sec(r, "server"); !has(s, report.StatusWarn, "ricorsione") {
		t.Errorf("server:\n%s", dump(s))
	}
	if s := sec(r, "axfr"); s.Status != report.StatusFail || !has(s, report.StatusFail, "aperto") {
		t.Errorf("axfr:\n%s", dump(s))
	}
	if s := sec(r, "dnssec"); !has(s, report.StatusWarn, "scade tra") {
		t.Errorf("dnssec expiry:\n%s", dump(s))
	}
}

func TestLameAndPrivate(t *testing.T) {
	sc := baseScenario(t, time.Now().Add(30*24*time.Hour))
	sc.dns.ans["ns2.other.net.|A"] = []dnsq.Record{{Name: "ns2.other.net.", Type: "A", Data: "10.0.0.5"}}
	delete(sc.dns.ans, "ns2.other.net.|AAAA")
	sc.net["8.0.0.1:53"] = func(q dns.Question) *dns.Msg { return new(dns.Msg) } // not AA
	r := run(t, sc, "example.com")
	s := sec(r, "server")
	if !has(s, report.StatusFail, "lame") || !has(s, report.StatusWarn, "privato") {
		t.Errorf("server:\n%s", dump(s))
	}
	if s := sec(r, "rete"); !has(s, report.StatusWarn, "stessa rete") {
		t.Errorf("rete:\n%s", dump(s))
	}
}

func TestDNSSECBrokenChain(t *testing.T) {
	sc := baseScenario(t, time.Now().Add(30*24*time.Hour))
	other := newSigner(t, "example.com.", 257)
	ds := other.key.ToDS(dns.SHA1)
	sc.net["9.9.9.1:53"] = func(orig func(dns.Question) *dns.Msg) func(dns.Question) *dns.Msg {
		return func(q dns.Question) *dns.Msg {
			m := orig(q)
			if q.Qtype == dns.TypeDS {
				m.Answer = []dns.RR{ds}
			}
			return m
		}
	}(sc.net["9.9.9.1:53"])
	r := run(t, sc, "example.com")
	s := sec(r, "dnssec")
	if !has(s, report.StatusFail, "Nessun DS corrisponde") || !has(s, report.StatusWarn, "SHA-1") {
		t.Errorf("dnssec:\n%s", dump(s))
	}
}

func TestSignedWithoutDS(t *testing.T) {
	sc := baseScenario(t, time.Now().Add(30*24*time.Hour))
	sc.net["9.9.9.1:53"] = func(orig func(dns.Question) *dns.Msg) func(dns.Question) *dns.Msg {
		return func(q dns.Question) *dns.Msg {
			m := orig(q)
			if q.Qtype == dns.TypeDS {
				m.Answer = nil
			}
			return m
		}
	}(sc.net["9.9.9.1:53"])
	r := run(t, sc, "example.com")
	if s := sec(r, "dnssec"); !has(s, report.StatusWarn, "catena non completa") {
		t.Errorf("dnssec:\n%s", dump(s))
	}
}

func TestNotApexAndNX(t *testing.T) {
	sc := baseScenario(t, time.Now().Add(30*24*time.Hour))
	sc.dns.auth["www.example.com."] = []dnsq.Record{{Name: "example.com.", Type: "SOA", Data: "ns1.example.com. hostmaster.example.com. 1 7200 3600 1209600 3600"}}
	r := run(t, sc, "www.example.com")
	if r.Zone != "example.com" || !has(sec(r, "delega"), report.StatusInfo, "non è l'apice") {
		t.Errorf("zone %q\n%s", r.Zone, dump(sec(r, "delega")))
	}
	if _, err := sc.checker().Check(context.Background(), "missing.example.com"); !errors.Is(err, ErrNotFound) {
		t.Errorf("want ErrNotFound, got %v", err)
	}
}

func TestSOATimers(t *testing.T) {
	s := report.New("soa", "SOA")
	soaTimers(s, rr("x. 1 IN SOA a. b. 1 300 600 86400 172800").(*dns.SOA))
	for _, want := range []string{"Retry", "Expire 1 giorno troppo basso", "oltre 1 giorno"} {
		if !has(s, report.StatusWarn, want) {
			t.Errorf("missing %q:\n%s", want, dump(s))
		}
	}
}

func TestRSABits(t *testing.T) {
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "x.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET}, Flags: 256, Protocol: 3, Algorithm: dns.RSASHA256}
	if _, err := k.Generate(1024); err != nil {
		t.Fatal(err)
	}
	if b := rsaBits(k); b != 1024 {
		t.Errorf("bits = %d", b)
	}
}
