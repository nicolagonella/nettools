package mailcheck

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// Validation of a single record pasted or built by the user (the "Record"
// tool). The same evaluation used by Check runs on the given text; SPF
// includes and DMARC report authorizations are still resolved live.

var quotedRe = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

// NormalizeRecord turns what a user may paste into the bare TXT value:
// `"v=spf1 ..." "more"` and zone-file lines (`name 300 IN TXT "..."`) are
// reduced to the concatenation of their quoted strings.
func NormalizeRecord(s string) string {
	s = strings.TrimSpace(s)
	if m := quotedRe.FindAllStringSubmatch(s, -1); m != nil {
		var b strings.Builder
		for _, q := range m {
			b.WriteString(strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(q[1]))
		}
		return strings.TrimSpace(b.String())
	}
	return strings.Join(strings.Fields(s), " ")
}

func newValidation(id, title, rec, version string) (*Section, bool) {
	s := newSection(id, title)
	if rec == "" {
		s.Add(StatusFail, "Record vuoto")
		return s, false
	}
	s.Records = []string{rec}
	if !hasVersion(rec, version) {
		s.Add(StatusFail, "Il record deve iniziare con %s", version)
		return s, false
	}
	if n := len(rec); n > 255 {
		s.Add(StatusInfo, "Il record è lungo %d caratteri: nel DNS va pubblicato come più stringhe di massimo 255 caratteri ciascuna (i resolver le concatenano)", n)
	}
	return s, true
}

// ValidateSPF evaluates an SPF record as if published at domain (optional):
// syntax, all qualifier and real DNS lookup count through the includes.
func (c *Checker) ValidateSPF(ctx context.Context, domain, record string) *Section {
	record = NormalizeRecord(record)
	s, ok := newValidation("spf", "SPF", record, "v=spf1")
	if !ok {
		return s
	}
	name := domain
	if name == "" {
		name = "(record)"
	}
	c.evalSPF(ctx, s, name, record)
	if len(record) > 450 {
		s.Add(StatusWarn, "Record molto lungo (%d caratteri): le risposte TXT del dominio rischiano di superare i 512 byte UDP", len(record))
	}
	return s
}

var dmarcTags = map[string]bool{
	"v": true, "p": true, "sp": true, "pct": true, "rua": true, "ruf": true,
	"adkim": true, "aspf": true, "fo": true, "rf": true, "ri": true, "np": true,
	"t": true, "psd": true,
}

// ValidateDMARC evaluates a DMARC record as if published at _dmarc.<domain>
// (domain optional: without it external rua/ruf authorizations are skipped).
func (c *Checker) ValidateDMARC(ctx context.Context, domain, record string) *Section {
	record = NormalizeRecord(record)
	s, ok := newValidation("dmarc", "DMARC", record, "v=DMARC1")
	if !ok {
		return s
	}
	c.evalDMARC(ctx, s, domain, domain, record)

	t := parseTags(record)
	for _, k := range t.keys {
		if !dmarcTags[k] {
			s.Add(StatusWarn, "Tag sconosciuto %q: viene ignorato", k)
		}
	}
	for _, k := range []string{"adkim", "aspf"} {
		if v, ok := t.get(k); ok && v != "r" && v != "s" {
			s.Add(StatusFail, "%s=%s non valido: ammessi r (relaxed) o s (strict)", k, v)
		}
	}
	for _, k := range []string{"sp", "np"} {
		if v, ok := t.get(k); ok {
			if v = strings.ToLower(v); v != "none" && v != "quarantine" && v != "reject" {
				s.Add(StatusFail, "%s=%s non valido: ammessi none, quarantine, reject", k, v)
			}
		}
	}
	if v, ok := t.get("fo"); ok {
		for _, o := range strings.Split(v, ":") {
			if o = strings.TrimSpace(o); o != "0" && o != "1" && o != "d" && o != "s" {
				s.Add(StatusFail, "fo=%s non valido: ammessi 0, 1, d, s separati da \":\"", v)
				break
			}
		}
		if _, ruf := t.get("ruf"); !ruf {
			s.Add(StatusInfo, "fo ha effetto solo con ruf")
		}
	}
	if v, ok := t.get("ri"); ok {
		if n, err := strconv.Atoi(v); err != nil || n <= 0 {
			s.Add(StatusFail, "ri=%s non valido: serve un numero di secondi", v)
		}
	}
	return s
}

// ValidateMTASTS checks the _mta-sts TXT record and/or the policy file.
// With a domain the policy is compared with the live MX records.
func (c *Checker) ValidateMTASTS(ctx context.Context, domain, record, policy string) *Section {
	record = NormalizeRecord(record)
	s := newSection("mta-sts", "MTA-STS")
	if record == "" && strings.TrimSpace(policy) == "" {
		s.Add(StatusFail, "Inserisci il record TXT, la policy o entrambi")
		return s
	}
	if record != "" {
		s.Records = []string{record}
		if !hasVersion(record, "v=STSv1") {
			s.Add(StatusFail, "Il record TXT deve iniziare con v=STSv1")
		} else {
			before := s.Status
			checkSTSID(s, record)
			if s.Status == before {
				s.Add(StatusOK, "Record TXT valido: ricorda di cambiare id a ogni modifica della policy")
			}
		}
	}
	if strings.TrimSpace(policy) == "" {
		return s
	}
	pol, err := ParseMTASTSPolicy(policy)
	if err != nil {
		s.Add(StatusFail, "Policy non valida: %v", err)
		return s
	}
	s.Details = pol
	var mx []MXHost
	if domain != "" {
		res, err := c.DNS.Query(ctx, domain, dns.TypeMX)
		if err != nil {
			s.Add(StatusWarn, "Impossibile leggere gli MX di %s: %v", domain, err)
		} else {
			for _, v := range res.Values("MX") {
				var h MXHost
				if _, err := fmt.Sscanf(v, "%d %s", &h.Pref, &h.Host); err == nil && h.Host != "." {
					mx = append(mx, h)
				}
			}
			if len(mx) == 0 {
				s.Add(StatusInfo, "%s non ha record MX: copertura degli MX non verificata", domain)
			}
		}
	}
	evalMTASTSPolicy(s, pol, mx)
	if len(mx) > 0 && pol.Mode != "none" {
		covered := 0
		for _, h := range mx {
			if policyCovers(pol.MX, h.Host) {
				covered++
			}
		}
		if covered == len(mx) {
			s.Add(StatusOK, "Tutti i %d MX attuali di %s sono coperti dalla policy", len(mx), domain)
		}
	}
	return s
}

// ValidateTLSRPT checks a _smtp._tls TXT record.
func (c *Checker) ValidateTLSRPT(record string) *Section {
	record = NormalizeRecord(record)
	s, ok := newValidation("tls-rpt", "TLS-RPT", record, "v=TLSRPTv1")
	if ok {
		evalTLSRPT(s, record)
	}
	return s
}

// ValidateBIMI checks a default._bimi TXT record; with a domain its live
// DMARC policy is checked too, as BIMI requires enforcement.
func (c *Checker) ValidateBIMI(ctx context.Context, domain, record string) *Section {
	record = NormalizeRecord(record)
	s, ok := newValidation("bimi", "BIMI", record, "v=BIMI1")
	if !ok {
		return s
	}
	var dm *DMARCInfo
	if domain != "" {
		_, dm = c.checkDMARC(ctx, domain)
		if dm != nil {
			s.Add(StatusInfo, "DMARC di %s: p=%s, pct=%d", domain, dm.Policy, dm.Pct)
		}
	} else {
		s.Add(StatusInfo, "Senza dominio la policy DMARC (che deve essere quarantine o reject) non viene verificata")
		dm = &DMARCInfo{Policy: "reject", Pct: 100}
	}
	evalBIMI(s, record, dm)
	t := parseTags(record)
	if l, _ := t.get("l"); l != "" && !strings.HasSuffix(strings.ToLower(l), ".svg") {
		s.Add(StatusWarn, "l= di solito punta a un file .svg (SVG Tiny PS)")
	}
	if a, _ := t.get("a"); a != "" && !strings.HasPrefix(strings.ToLower(a), "https://") {
		s.Add(StatusFail, "a= deve essere un URL HTTPS al certificato VMC/CMC (.pem)")
	}
	return s
}

// ValidateTypes lists the types accepted by Validate.
var ValidateTypes = []string{"spf", "dmarc", "mta-sts", "tls-rpt", "bimi"}

// Validate dispatches to the Validate* function of the given type.
// policy is used only for mta-sts.
func (c *Checker) Validate(ctx context.Context, typ, domain, record, policy string) (*Section, error) {
	switch typ {
	case "spf":
		return c.ValidateSPF(ctx, domain, record), nil
	case "dmarc":
		return c.ValidateDMARC(ctx, domain, record), nil
	case "mta-sts":
		return c.ValidateMTASTS(ctx, domain, record, policy), nil
	case "tls-rpt":
		return c.ValidateTLSRPT(record), nil
	case "bimi":
		return c.ValidateBIMI(ctx, domain, record), nil
	}
	return nil, fmt.Errorf("tipo non supportato: %q", typ)
}
