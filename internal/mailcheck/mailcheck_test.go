package mailcheck

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"strumentiweb/internal/dnsq"
)

// fakeDNS answers from a map keyed by "fqdn|TYPE"; unknown names are NXDOMAIN.
type fakeDNS map[string][]dnsq.Record

func (f fakeDNS) add(name, typ string, data ...string) fakeDNS {
	fq := strings.ToLower(dns.Fqdn(name))
	for _, d := range data {
		f[fq+"|"+typ] = append(f[fq+"|"+typ], dnsq.Record{Name: fq, Type: typ, TTL: 300, Data: d})
	}
	return f
}

func (f fakeDNS) Query(_ context.Context, name string, qtype uint16) (*dnsq.Result, error) {
	fq := strings.ToLower(dns.Fqdn(name))
	recs, ok := f[fq+"|"+dns.TypeToString[qtype]]
	res := &dnsq.Result{Name: fq, Type: dns.TypeToString[qtype], Rcode: "NOERROR", Answer: recs}
	if !ok {
		res.Rcode = "NXDOMAIN"
	}
	return res, nil
}

func statuses(s *Section) string {
	var b strings.Builder
	for _, f := range s.Findings {
		b.WriteString(string(f.Status) + ": " + f.Message + "\n")
	}
	return b.String()
}

func hasFinding(s *Section, st Status, substr string) bool {
	for _, f := range s.Findings {
		if f.Status == st && strings.Contains(f.Message, substr) {
			return true
		}
	}
	return false
}

func TestSPFLookupCount(t *testing.T) {
	f := fakeDNS{}
	f.add("example.com", "TXT", "v=spf1 include:a.test include:b.test mx -all", "google-site-verification=x")
	f.add("a.test", "TXT", "v=spf1 ip4:192.0.2.0/24 include:c.test ~all")
	f.add("b.test", "TXT", "v=spf1 a exists:%{i}.x.test -all")
	f.add("c.test", "TXT", "v=spf1 ip6:2001:db8::/32 -all")
	c := &Checker{DNS: f}

	s := c.checkSPF(context.Background(), "example.com")
	if s.Status != StatusOK {
		t.Fatalf("status %s\n%s", s.Status, statuses(s))
	}
	// include a, include b, mx, include c, a, exists = 6
	if !hasFinding(s, StatusOK, "6 lookup") {
		t.Errorf("expected 6 lookups\n%s", statuses(s))
	}
	root := s.Details.(*SPFNode)
	if len(root.Children) != 2 || len(root.Children[0].Children) != 1 {
		t.Errorf("unexpected tree: %+v", root)
	}
}

func TestSPFErrors(t *testing.T) {
	tests := []struct {
		name   string
		dns    fakeDNS
		status Status
		want   string
	}{
		{"missing", fakeDNS{}.add("example.com", "TXT", "hello"), StatusFail, "Nessun record SPF"},
		{"duplicate", fakeDNS{}.add("example.com", "TXT", "v=spf1 -all", "v=spf1 ~all"), StatusFail, "2 record SPF"},
		{"plus all", fakeDNS{}.add("example.com", "TXT", "v=spf1 +all"), StatusFail, "+all"},
		{"no all", fakeDNS{}.add("example.com", "TXT", "v=spf1 mx"), StatusWarn, "non termina"},
		{"bad include", fakeDNS{}.add("example.com", "TXT", "v=spf1 include:gone.test -all"), StatusFail, "gone.test non pubblica"},
		{"loop", fakeDNS{}.add("example.com", "TXT", "v=spf1 include:l.test -all").add("l.test", "TXT", "v=spf1 include:example.com -all"), StatusFail, "ciclico"},
		{"bad ip", fakeDNS{}.add("example.com", "TXT", "v=spf1 ip4:300.1.1.1 -all"), StatusFail, "non valido"},
		{"unknown mech", fakeDNS{}.add("example.com", "TXT", "v=spf1 foo:bar -all"), StatusFail, "sconosciuto"},
		{"ptr", fakeDNS{}.add("example.com", "TXT", "v=spf1 ptr -all"), StatusWarn, "ptr"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := (&Checker{DNS: tt.dns}).checkSPF(context.Background(), "example.com")
			if !hasFinding(s, tt.status, tt.want) {
				t.Errorf("want %s %q\n%s", tt.status, tt.want, statuses(s))
			}
		})
	}
}

func TestSPFTooManyLookups(t *testing.T) {
	f := fakeDNS{}
	var b strings.Builder
	b.WriteString("v=spf1")
	for i := range 11 {
		d := string(rune('a'+i)) + ".test"
		b.WriteString(" include:" + d)
		f.add(d, "TXT", "v=spf1 -all")
	}
	f.add("example.com", "TXT", b.String()+" -all")
	s := (&Checker{DNS: f}).checkSPF(context.Background(), "example.com")
	if !hasFinding(s, StatusFail, "11 lookup") {
		t.Errorf("expected lookup limit failure\n%s", statuses(s))
	}
}

func TestDMARC(t *testing.T) {
	tests := []struct {
		name   string
		dns    fakeDNS
		domain string
		status Status
		want   string
		policy string
	}{
		{"reject", fakeDNS{}.add("_dmarc.example.com", "TXT", "v=DMARC1; p=reject; rua=mailto:d@example.com"), "example.com", StatusOK, "p=reject", "reject"},
		{"none", fakeDNS{}.add("_dmarc.example.com", "TXT", "v=DMARC1; p=none; rua=mailto:d@example.com"), "example.com", StatusWarn, "p=none", "none"},
		{"missing", fakeDNS{}, "example.com", StatusFail, "Nessun record DMARC", ""},
		{"no rua", fakeDNS{}.add("_dmarc.example.com", "TXT", "v=DMARC1; p=quarantine"), "example.com", StatusWarn, "Manca rua", "quarantine"},
		{"pct", fakeDNS{}.add("_dmarc.example.com", "TXT", "v=DMARC1; p=reject; pct=20; rua=mailto:d@example.com"), "example.com", StatusWarn, "pct=20", "reject"},
		{"external rua unauthorized", fakeDNS{}.add("_dmarc.example.com", "TXT", "v=DMARC1; p=reject; rua=mailto:x@reports.test"), "example.com", StatusWarn, "non autorizza", "reject"},
		{"inherited sp", fakeDNS{}.add("_dmarc.example.co.uk", "TXT", "v=DMARC1; p=reject; sp=none; rua=mailto:d@example.co.uk"), "mail.example.co.uk", StatusWarn, "sp=none", "none"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, info := (&Checker{DNS: tt.dns}).checkDMARC(context.Background(), tt.domain)
			if !hasFinding(s, tt.status, tt.want) {
				t.Errorf("want %s %q\n%s", tt.status, tt.want, statuses(s))
			}
			if tt.policy != "" && (info == nil || info.Policy != tt.policy) {
				t.Errorf("policy = %+v, want %s", info, tt.policy)
			}
		})
	}
}

func TestDKIM(t *testing.T) {
	key := func(bits int) string {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
		return base64.StdEncoding.EncodeToString(der)
	}
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)

	f := fakeDNS{}
	f.add("google._domainkey.example.com", "TXT", "v=DKIM1; k=rsa; p="+key(2048))
	f.add("weak._domainkey.example.com", "TXT", "v=DKIM1; p="+key(1024))
	f.add("ed._domainkey.example.com", "TXT", "v=DKIM1; k=ed25519; p="+base64.StdEncoding.EncodeToString(edPub))
	f.add("old._domainkey.example.com", "TXT", "v=DKIM1; p=")
	s := (&Checker{DNS: f}).checkDKIM(context.Background(), "example.com", []string{"weak", "ed", "old"})

	for _, want := range []struct {
		st  Status
		msg string
	}{
		{StatusOK, "google: RSA 2048"},
		{StatusWarn, "weak: RSA 1024"},
		{StatusOK, "ed: Ed25519"},
		{StatusInfo, "old: chiave revocata"},
	} {
		if !hasFinding(s, want.st, want.msg) {
			t.Errorf("want %s %q\n%s", want.st, want.msg, statuses(s))
		}
	}

	none := (&Checker{DNS: fakeDNS{}}).checkDKIM(context.Background(), "example.com", nil)
	if none.Status != StatusWarn {
		t.Errorf("no selectors found: status %s", none.Status)
	}
}

func TestMTASTSPolicy(t *testing.T) {
	p, err := ParseMTASTSPolicy("version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmax_age: 604800\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != "enforce" || p.MaxAge != 604800 || len(p.MX) != 2 {
		t.Fatalf("parsed %+v", p)
	}
	for host, want := range map[string]bool{
		"mail.example.com.": true, "MX1.example.net": true,
		"a.b.example.net": false, "example.net": false, "other.example.com": false,
	} {
		if got := policyCovers(p.MX, host); got != want {
			t.Errorf("policyCovers(%s) = %v, want %v", host, got, want)
		}
	}
	for _, bad := range []string{
		"mode: enforce\nmx: a\nmax_age: 1",
		"version: STSv1\nmode: strict\nmx: a\nmax_age: 1",
		"version: STSv1\nmode: enforce\nmax_age: 1",
		"version: STSv1\nmode: enforce\nmx: a",
	} {
		if _, err := ParseMTASTSPolicy(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestCheckReport(t *testing.T) {
	f := fakeDNS{}
	f.add("example.com", "MX", "10 mx.example.com.")
	f.add("mx.example.com", "A", "93.184.215.14")
	f.add("14.215.184.93.in-addr.arpa", "PTR", "mx.example.com.")
	f.add("example.com", "TXT", "v=spf1 mx -all")
	f.add("_dmarc.example.com", "TXT", "v=DMARC1; p=reject; rua=mailto:dmarc@example.com")
	f.add("selector1._domainkey.example.com", "TXT", "v=DKIM1; k=ed25519; p="+base64.StdEncoding.EncodeToString(make([]byte, 32)))

	r := (&Checker{DNS: f}).Check(context.Background(), "example.com", Options{})
	want := map[string]Status{"mx": StatusOK, "spf": StatusOK, "dmarc": StatusOK, "dkim": StatusOK, "mta-sts": StatusInfo, "tls-rpt": StatusInfo, "bimi": StatusInfo, "blacklist": StatusOK}
	if len(r.Sections) != len(want) {
		t.Fatalf("got %d sections", len(r.Sections))
	}
	for _, s := range r.Sections {
		if s.Status != want[s.ID] {
			t.Errorf("%s: status %s, want %s\n%s", s.ID, s.Status, want[s.ID], statuses(s))
		}
	}
}

// failPTR wraps a fakeDNS and fails every PTR query, like a resolver timeout.
type failPTR struct{ fakeDNS }

func (f failPTR) Query(ctx context.Context, name string, qtype uint16) (*dnsq.Result, error) {
	if qtype == dns.TypePTR {
		return nil, context.DeadlineExceeded
	}
	return f.fakeDNS.Query(ctx, name, qtype)
}

func TestMXPTR(t *testing.T) {
	f := fakeDNS{}
	f.add("example.com", "MX", "10 mx.example.com.")
	f.add("mx.example.com", "A", "93.184.215.14")
	// Two PTRs: only the second resolves back to the IP.
	f.add("14.215.184.93.in-addr.arpa", "PTR", "other.example.net.", "mx.example.com.")

	s, hosts, _ := (&Checker{DNS: f}).checkMX(context.Background(), "example.com")
	if s.Status != StatusOK || !hosts[0].Addrs[0].FCrDNS {
		t.Errorf("multi-PTR: status %s %+v\n%s", s.Status, hosts, statuses(s))
	}

	s, _, _ = (&Checker{DNS: failPTR{f}}).checkMX(context.Background(), "example.com")
	if !hasFinding(s, StatusInfo, "PTR non verificabile") || hasFinding(s, StatusWarn, "non ha un record PTR") {
		t.Errorf("lookup error reported as missing PTR\n%s", statuses(s))
	}
}
