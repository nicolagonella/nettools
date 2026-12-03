package mailheaders

import (
	"os"
	"strings"
	"testing"

	"strumentiweb/internal/report"
)

func load(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func sec(a *Analysis, id string) *report.Section {
	for _, s := range a.Sections {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func has(s *report.Section, st report.Status, sub string) bool {
	for _, f := range s.Findings {
		if f.Status == st && strings.Contains(f.Message, sub) {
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

func TestAnalyzeGmail(t *testing.T) {
	for _, crlf := range []bool{false, true} {
		raw := load(t, "gmail.eml")
		if crlf {
			raw = strings.ReplaceAll(raw, "\n", "\r\n")
		}
		a, err := Analyze(raw)
		if err != nil {
			t.Fatal(err)
		}
		if a.Summary.Subject != "Offerta speciale €" || a.Summary.FromDomain != "example.it" || a.Summary.Mailer != "Mozilla Thunderbird" {
			t.Errorf("summary %+v", a.Summary)
		}
		if len(a.Hops) != 3 {
			t.Fatalf("hops: %+v", a.Hops)
		}
		h0, h1, h2 := a.Hops[0], a.Hops[1], a.Hops[2]
		if h0.IP != "93.40.1.2" || h0.By != "mail.example.it" || h0.With != "ESMTPSA" || h0.TLS != "TLS 1.3" || h0.From != "192.168.1.20" {
			t.Errorf("hop1 %+v", h0)
		}
		if h1.IP != "185.60.10.25" || h1.RDNS != "mail.example.it" || h1.By != "mx.google.com" || h1.TLS != "TLS 1.3" || h1.Cipher != "TLS_AES_256_GCM_SHA384" || !h1.Encrypted {
			t.Errorf("hop2 %+v", h1)
		}
		if h1.DelaySec == nil || *h1.DelaySec != 454 {
			t.Errorf("hop2 delay %v", h1.DelaySec)
		}
		if h2.IP != "" || h2.By != "2002:a05:6a10:8c4a:b0:5a1:1234:abcd" || h2.With != "SMTP" {
			t.Errorf("hop3 %+v", h2)
		}
		if a.OriginIP != "185.60.10.25" {
			t.Errorf("origin %s", a.OriginIP)
		}
		if len(a.DKIM) != 1 || a.DKIM[0].Domain != "example.it" || a.DKIM[0].Selector != "sel1" || !a.DKIM[0].Aligned || a.DKIM[0].Result != "pass" {
			t.Errorf("dkim %+v", a.DKIM)
		}
		if a.ARC.Count != 1 || a.ARC.CV != "none" {
			t.Errorf("arc %+v", a.ARC)
		}
		if m := sec(a, "message"); !has(m, report.StatusWarn, "Reply-To") {
			t.Errorf("message\n%s", dump(m))
		}
		if s := sec(a, "hops"); !has(s, report.StatusWarn, "ritardo di 7m34s") {
			t.Errorf("hops\n%s", dump(s))
		}
		au := sec(a, "auth")
		if au.Status != report.StatusOK || !has(au, report.StatusOK, "dmarc=pass") || !has(au, report.StatusInfo, "mx.google.com") {
			t.Errorf("auth\n%s", dump(au))
		}
		al := sec(a, "align")
		if !has(al, report.StatusOK, "SPF allineato") || !has(al, report.StatusOK, "DMARC passa") {
			t.Errorf("align\n%s", dump(al))
		}
		if sp := sec(a, "spam"); sp == nil || !has(sp, report.StatusInfo, "score=-0.1") {
			t.Errorf("spam %+v", sp)
		}
	}
}

func TestParseFieldsTolerant(t *testing.T) {
	raw := "\n\nFrom MAILER-DAEMON Thu Dec  3 10:00:00 2026\nSubject: a\n  folded\nnot a header line\nTo: b@example.com\n"
	f, err := ParseFields(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 2 || f[0].Value != "a folded" || f[1].Name != "To" {
		t.Errorf("%+v", f)
	}
	if _, err := ParseFields("just some text\nwithout headers"); err == nil {
		t.Error("expected error")
	}
}

func TestReceivedVariants(t *testing.T) {
	tests := []struct {
		raw              string
		ip, from, by, w  string
		tls              string
		encrypted, dated bool
	}{
		{"from [203.0.113.7] (helo=client.example.org) by mx.example.com with esmtps  (TLS1.3) tls TLS_AES_256_GCM_SHA384 (Exim 4.96) (envelope-from <a@example.org>) id 1abc; Thu, 03 Dec 2026 10:00:00 +0000",
			"203.0.113.7", "client.example.org", "mx.example.com", "esmtps", "TLS 1.3", true, true},
		{"from AM0PR01MB1234.eurprd01.prod.exchangelabs.com (2603:10a6:208:1::12) by AM0PR01MB5678.eurprd01.prod.exchangelabs.com with HTTPS; Thu, 3 Dec 2026 10:00:00 +0000",
			"2603:10a6:208:1::12", "AM0PR01MB1234.eurprd01.prod.exchangelabs.com", "AM0PR01MB5678.eurprd01.prod.exchangelabs.com", "HTTPS", "", true, true},
		{"from EUR05-AM6-obe.outbound.protection.outlook.com (mail-am6eur05on2100.outbound.protection.outlook.com [40.107.22.100]) by mx.example.com (Postfix) with ESMTPS id 4Y; Thu, 3 Dec 2026 10:00:00 +0000",
			"40.107.22.100", "EUR05-AM6-obe.outbound.protection.outlook.com", "mx.example.com", "ESMTPS", "", true, true},
		{"from host (unknown [198.51.100.9]) by relay with SMTP; garbage date",
			"198.51.100.9", "host", "relay", "SMTP", "", false, false},
		{"from 10.0.0.5 by mx.example.com with ESMTP (version=TLS1_2, cipher=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384); Thu, 3 Dec 2026 10:00:00 +0000",
			"10.0.0.5", "10.0.0.5", "mx.example.com", "ESMTP", "TLS 1.2", true, true},
	}
	for _, tt := range tests {
		h := parseReceived(tt.raw)
		if h.IP != tt.ip || h.From != tt.from || h.By != tt.by || h.With != tt.w || h.TLS != tt.tls || h.Encrypted != tt.encrypted || (h.Time != nil) != tt.dated {
			t.Errorf("%s\n got %+v", tt.raw, h)
		}
	}
}

func TestAlignmentFail(t *testing.T) {
	raw := `Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=bounces.sender.test; dkim=pass header.d=sender.test; dmarc=fail header.from=bank.example
Return-Path: <x@bounces.sender.test>
DKIM-Signature: v=1; d=sender.test; s=k1; a=rsa-sha256; h=from; b=xx
From: "support@bank.example" <phish@bank.example>
Date: Thu, 3 Dec 2026 10:00:00 +0000
Message-ID: <1@sender.test>
`
	a, err := Analyze(raw)
	if err != nil {
		t.Fatal(err)
	}
	al := sec(a, "align")
	if !has(al, report.StatusFail, "DMARC fallisce") || !has(al, report.StatusInfo, "non allineata") {
		t.Errorf("align\n%s", dump(al))
	}
	if au := sec(a, "auth"); !has(au, report.StatusFail, "dmarc=fail") {
		t.Errorf("auth\n%s", dump(au))
	}
	if m := sec(a, "message"); !has(m, report.StatusWarn, "nome visualizzato") {
		t.Errorf("address in display name not flagged\n%s", dump(m))
	}
	if !has(sec(a, "hops"), report.StatusWarn, "Nessun header Received") {
		t.Error("missing Received not reported")
	}
}

func TestAuthResultsParsing(t *testing.T) {
	id, rs := parseAuthResults(`spf.example.com 1; auth=pass (cram-md5) smtp.auth=user; dkim=fail (bad; signature) header.d="ex.com"; none`)
	if id != "spf.example.com" || len(rs) != 2 || rs[1].Result != "fail" || rs[1].Props["header.d"] != "ex.com" || rs[1].Comment != "bad; signature" {
		t.Errorf("%s %+v", id, rs)
	}
}
