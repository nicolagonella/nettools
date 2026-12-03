package mailcheck

import (
	"context"
	"testing"
)

func TestNormalizeRecord(t *testing.T) {
	for in, want := range map[string]string{
		`v=spf1  mx   -all`:                                   "v=spf1 mx -all",
		`"v=spf1 include:a.test " "-all"`:                     "v=spf1 include:a.test -all",
		`_dmarc.example.com. 300 IN TXT "v=DMARC1; p=reject"`: "v=DMARC1; p=reject",
		`"v=BIMI1; l=https://x.test/a\"b.svg"`:                `v=BIMI1; l=https://x.test/a"b.svg`,
		"  v=TLSRPTv1; rua=mailto:tls@example.com \n":         "v=TLSRPTv1; rua=mailto:tls@example.com",
	} {
		if got := NormalizeRecord(in); got != want {
			t.Errorf("NormalizeRecord(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	f := fakeDNS{}
	f.add("a.test", "TXT", "v=spf1 ip4:192.0.2.0/24 include:c.test ~all")
	f.add("c.test", "TXT", "v=spf1 -all")
	f.add("example.com", "MX", "10 mx1.example.com.", "20 mx2.example.net.")
	f.add("_dmarc.example.com", "TXT", "v=DMARC1; p=none")
	c := &Checker{DNS: f}
	ctx := context.Background()

	tests := []struct {
		name, typ, domain, record, policy string
		status                            Status
		want                              string
	}{
		{"spf ok", "spf", "example.com", `"v=spf1 include:a.test mx -all"`, "", StatusOK, "3 lookup"},
		{"spf no version", "spf", "example.com", "include:a.test -all", "", StatusFail, "v=spf1"},
		{"spf bad include", "spf", "", "v=spf1 include:gone.test -all", "", StatusFail, "gone.test non pubblica"},
		{"dmarc ok", "dmarc", "example.com", "v=DMARC1; p=reject; rua=mailto:d@example.com", "", StatusOK, "p=reject"},
		{"dmarc bad adkim", "dmarc", "", "v=DMARC1; p=reject; rua=mailto:d@x.test; adkim=x", "", StatusFail, "adkim=x"},
		{"dmarc unknown tag", "dmarc", "", "v=DMARC1; p=reject; rua=mailto:d@x.test; foo=1", "", StatusWarn, "sconosciuto"},
		{"dmarc external rua", "dmarc", "example.com", "v=DMARC1; p=reject; rua=mailto:d@reports.test", "", StatusWarn, "non autorizza"},
		{"dmarc bad fo", "dmarc", "", "v=DMARC1; p=reject; rua=mailto:d@x.test; ruf=mailto:d@x.test; fo=2", "", StatusFail, "fo=2"},
		{"tls-rpt ok", "tls-rpt", "", "v=TLSRPTv1; rua=mailto:tls@example.com", "", StatusOK, "Report TLS"},
		{"tls-rpt bad", "tls-rpt", "", "v=TLSRPTv1; rua=ftp://x", "", StatusFail, "ammessi solo"},
		{"bimi dmarc none", "bimi", "example.com", "v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem", "", StatusFail, "BIMI richiede DMARC"},
		{"bimi no domain", "bimi", "", "v=BIMI1; l=https://example.com/logo.svg", "", StatusWarn, "VMC"},
		{"mta-sts id", "mta-sts", "", "v=STSv1; id=2026-12-03", "", StatusFail, "id="},
		{"mta-sts policy uncovered", "mta-sts", "example.com", "v=STSv1; id=20261203", "version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: 604800\n", StatusFail, "mx2.example.net"},
		{"mta-sts policy covered", "mta-sts", "example.com", "", "version: STSv1\nmode: enforce\nmx: mx1.example.com\nmx: *.example.net\nmax_age: 604800\n", StatusOK, "Tutti i 2 MX"},
		{"mta-sts bad policy", "mta-sts", "", "", "version: STSv1\nmode: strict\nmx: a\nmax_age: 1", StatusFail, "mode non valido"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := c.Validate(ctx, tt.typ, tt.domain, tt.record, tt.policy)
			if err != nil {
				t.Fatal(err)
			}
			if !hasFinding(s, tt.status, tt.want) {
				t.Errorf("want %s %q\n%s", tt.status, tt.want, statuses(s))
			}
		})
	}
	if _, err := c.Validate(ctx, "dkim", "", "", ""); err == nil {
		t.Error("unknown type accepted")
	}
}

func TestCheckBlacklist(t *testing.T) {
	f := fakeDNS{}
	f.add("example.com", "MX", "10 mx.example.com.")
	f.add("mx.example.com", "A", "93.184.215.14", "10.0.0.1")
	f.add("14.215.184.93.zen.spamhaus.org", "A", "127.0.0.2")
	r := (&Checker{DNS: f}).Check(context.Background(), "example.com", Options{})
	var bl *Section
	for _, s := range r.Sections {
		if s.ID == "blacklist" {
			bl = s
		}
	}
	if bl == nil || bl.Status != StatusFail || !hasFinding(bl, StatusFail, "Spamhaus ZEN") {
		t.Fatalf("blacklist section: %+v", bl)
	}
}
