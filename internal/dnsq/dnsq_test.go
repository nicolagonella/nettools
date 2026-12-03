package dnsq

import "testing"

func TestNormalizeName(t *testing.T) {
	ok := map[string]string{
		" Example.COM. ":      "example.com",
		"_dmarc.example.com":  "_dmarc.example.com",
		"perché.it":           "xn--perch-fsa.it",
		"s1._domainkey.a.com": "s1._domainkey.a.com",
	}
	for in, want := range ok {
		got, err := NormalizeName(in)
		if err != nil || got != want {
			t.Errorf("NormalizeName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "a..b", "exa mple.com", "a/b.com", "x;rm.com"} {
		if _, err := NormalizeName(bad); err == nil {
			t.Errorf("NormalizeName(%q) should fail", bad)
		}
	}
}

func TestServerAddr(t *testing.T) {
	for in, want := range map[string]string{"1.1.1.1": "1.1.1.1:53", "2606:4700::1111": "[2606:4700::1111]:53", "9.9.9.9:5353": "9.9.9.9:5353"} {
		if got, err := ServerAddr(in); err != nil || got != want {
			t.Errorf("ServerAddr(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ServerAddr("dns.google"); err == nil {
		t.Error("hostname should be rejected")
	}
}
