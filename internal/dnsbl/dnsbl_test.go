package dnsbl

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/report"
)

// fakeDNS answers from a map keyed by "fqdn|TYPE"; unknown names are NXDOMAIN.
type fakeDNS map[string][]string

func (f fakeDNS) add(name, typ string, data ...string) fakeDNS {
	k := strings.ToLower(dns.Fqdn(name)) + "|" + typ
	f[k] = append(f[k], data...)
	return f
}

func (f fakeDNS) Query(_ context.Context, name string, qtype uint16) (*dnsq.Result, error) {
	fq := strings.ToLower(dns.Fqdn(name))
	typ := dns.TypeToString[qtype]
	vals, ok := f[fq+"|"+typ]
	res := &dnsq.Result{Name: fq, Type: typ, Rcode: "NOERROR"}
	if !ok {
		res.Rcode = "NXDOMAIN"
	}
	for _, v := range vals {
		res.Answer = append(res.Answer, dnsq.Record{Name: fq, Type: typ, Data: v})
	}
	return res, nil
}

func find(rs []Result, zone, target string) *Result {
	for i := range rs {
		if rs[i].Zone == zone && rs[i].Target == target {
			return &rs[i]
		}
	}
	return nil
}

func TestReverseIP(t *testing.T) {
	if got := ReverseIP(netip.MustParseAddr("192.0.2.99")); got != "99.2.0.192" {
		t.Errorf("v4: %s", got)
	}
	got := ReverseIP(netip.MustParseAddr("2001:db8:1:2:3:4:567:89ab"))
	if want := "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.8.b.d.0.1.0.0.2"; got != want {
		t.Errorf("v6: %s", got)
	}
}

func TestDecode(t *testing.T) {
	tests := []struct {
		dec     func(netip.Addr) decoded
		code    string
		sev     report.Status
		refused bool
		want    string
	}{
		{decodeZEN, "127.0.0.2", report.StatusFail, false, "SBL"},
		{decodeZEN, "127.0.0.4", report.StatusFail, false, "XBL"},
		{decodeZEN, "127.0.0.10", report.StatusWarn, false, "PBL"},
		{decodeZEN, "127.0.0.11", report.StatusWarn, false, "PBL"},
		{decodeZEN, "127.255.255.254", "", true, "resolver pubblico"},
		{decodeZEN, "127.255.255.255", "", true, "troppe query"},
		{decodeZEN, "127.255.255.252", "", true, "zona"},
		{decodeDBL, "127.0.1.4", report.StatusFail, false, "phishing"},
		{decodeDBL, "127.255.255.254", "", true, "resolver"},
		{decodeURIBL, "127.0.0.1", "", true, "bloccata"},
		{decodeURIBL, "127.0.0.4", report.StatusWarn, false, "grey"},
		{decodeURIBL, "127.0.0.2", report.StatusFail, false, "black"},
		{decodeSURBL, "127.0.0.1", "", true, "bloccata"},
		{decodeSURBL, "127.0.0.24", report.StatusFail, false, "phishing, malware"},
		{decodeDNSWL, "127.0.15.2", report.StatusOK, false, "media"},
		{decodeDNSWL, "127.0.0.255", "", true, "rifiutata"},
		{decodeSpamRATS, "127.0.0.37", report.StatusWarn, false, "NoPtr"},
	}
	for _, tt := range tests {
		d := tt.dec(netip.MustParseAddr(tt.code))
		if d.refused != tt.refused || (!tt.refused && d.severity != tt.sev) || !strings.Contains(d.meaning, tt.want) {
			t.Errorf("%s: got %+v", tt.code, d)
		}
	}
}

func TestCheckIP(t *testing.T) {
	f := fakeDNS{}
	f.add("2.0.0.127.zen.spamhaus.org", "A", "127.0.0.2", "127.0.0.10")
	f.add("2.0.0.127.zen.spamhaus.org", "TXT", "https://check.spamhaus.org/sbl/query/SBL2")
	f.add("2.0.0.127.bl.spamcop.net", "A", "127.0.0.2")
	f.add("2.0.0.127.b.barracudacentral.org", "A", "198.51.100.1") // NXDOMAIN rewriting
	f.add("2.0.0.127.list.dnswl.org", "A", "127.0.0.255")
	c := &Checker{DNS: f}

	rep, err := c.Check(context.Background(), "127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	zen := find(rep.Results, "zen.spamhaus.org", "127.0.0.2")
	if zen.Status != Listed || zen.Severity != report.StatusFail || len(zen.Codes) != 2 || len(zen.TXT) != 1 || zen.Delist == "" {
		t.Errorf("zen: %+v", zen)
	}
	if r := find(rep.Results, "b.barracudacentral.org", "127.0.0.2"); r.Status != Error {
		t.Errorf("barracuda: %+v", r)
	}
	if r := find(rep.Results, "list.dnswl.org", "127.0.0.2"); r.Status != Refused {
		t.Errorf("dnswl: %+v", r)
	}
	if r := find(rep.Results, "psbl.surriel.com", "127.0.0.2"); r.Status != Clean {
		t.Errorf("psbl: %+v", r)
	}
	if rep.Section.Status != report.StatusFail {
		t.Errorf("section %s", rep.Section.Status)
	}
}

func TestRefusedIsNotListing(t *testing.T) {
	f := fakeDNS{}
	f.add("14.215.184.93.zen.spamhaus.org", "A", "127.255.255.254")
	rep, err := (&Checker{DNS: f}).Check(context.Background(), "93.184.215.14")
	if err != nil {
		t.Fatal(err)
	}
	r := find(rep.Results, "zen.spamhaus.org", "93.184.215.14")
	if r.Status != Refused {
		t.Fatalf("got %+v", r)
	}
	if rep.Section.Status != report.StatusWarn {
		t.Errorf("section %s: %+v", rep.Section.Status, rep.Section.Findings)
	}
	for _, f := range rep.Section.Findings {
		if strings.Contains(f.Message, "è listato") {
			t.Errorf("refused reported as listing: %s", f.Message)
		}
	}
}

func TestCheckDomain(t *testing.T) {
	f := fakeDNS{}
	f.add("example.com", "MX", "20 mx2.example.com.", "10 mx1.example.com.")
	f.add("mx1.example.com", "A", "93.184.215.14")
	f.add("mx2.example.com", "A", "93.184.215.15", "10.0.0.1")
	f.add("mx2.example.com", "AAAA", "2606:2800:21f:cb07:6820:80da:af6b:8b2c")
	f.add("example.com", "A", "93.184.215.14")
	f.add("www.example.com.dbl.spamhaus.org", "A", "127.0.1.2")
	f.add("example.com.multi.uribl.com", "A", "127.0.0.1")
	c := &Checker{DNS: f}

	rep, err := c.Check(context.Background(), "WWW.Example.com.")
	if err == nil {
		// www.example.com has no MX: only its A record would be used.
		if rep.Kind != KindDomain || rep.Query != "www.example.com" {
			t.Errorf("%+v", rep)
		}
		if r := find(rep.Results, "dbl.spamhaus.org", "www.example.com"); r.Status != Listed {
			t.Errorf("dbl %+v", r)
		}
		if r := find(rep.Results, "multi.uribl.com", "www.example.com"); r.Status != Refused || r.Query != "example.com.multi.uribl.com" {
			t.Errorf("uribl %+v", r)
		}
	} else {
		t.Fatal(err)
	}

	rep, _ = c.Check(context.Background(), "example.com")
	var ips []string
	for _, t := range rep.IPs {
		ips = append(ips, t.IP)
	}
	if got := strings.Join(ips, ","); got != "93.184.215.14,93.184.215.15,2606:2800:21f:cb07:6820:80da:af6b:8b2c" {
		t.Errorf("ips %s", got)
	}
	if rep.IPs[0].Source != "MX mx1.example.com" {
		t.Errorf("source %+v", rep.IPs[0])
	}
	// IPv6 is only checked on lists that support it.
	if find(rep.Results, "bl.spamcop.net", "2606:2800:21f:cb07:6820:80da:af6b:8b2c") != nil {
		t.Error("IPv6 checked on an IPv4-only list")
	}
	if find(rep.Results, "zen.spamhaus.org", "2606:2800:21f:cb07:6820:80da:af6b:8b2c") == nil {
		t.Error("IPv6 not checked on ZEN")
	}
}

func TestParseQuery(t *testing.T) {
	for _, bad := range []string{"10.1.2.3", "::1", "192.168.1.1", "localhost", "", "a b.com", "fe80::1%eth0"} {
		if _, _, err := ParseQuery(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	for _, good := range []string{"8.8.8.8", "2001:4860:4860::8888", "example.com", "127.0.0.2"} {
		if _, _, err := ParseQuery(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
}
