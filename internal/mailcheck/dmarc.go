package mailcheck

import (
	"context"
	"strconv"
	"strings"
)

type DMARCInfo struct {
	Record  string `json:"record"`
	FoundAt string `json:"found_at"`
	Policy  string `json:"policy"` // effective policy for the checked domain
	Pct     int    `json:"pct"`
}

func (c *Checker) checkDMARC(ctx context.Context, domain string) (*Section, *DMARCInfo) {
	s := newSection("dmarc", "DMARC")
	org := orgDomain(domain)
	at := domain
	recs, err := c.txtWithPrefix(ctx, "_dmarc."+domain, "v=DMARC1")
	if err == nil && len(recs) == 0 && org != domain {
		at = org
		recs, err = c.txtWithPrefix(ctx, "_dmarc."+org, "v=DMARC1")
	}
	if err != nil {
		s.Add(StatusFail, "Errore DNS: %v", err)
		return s, nil
	}
	s.Records = recs
	switch {
	case len(recs) == 0:
		s.Add(StatusFail, "Nessun record DMARC: i destinatari non sanno come trattare i messaggi che falliscono SPF/DKIM e non ricevi report")
		return s, nil
	case len(recs) > 1:
		s.Add(StatusFail, "Trovati %d record DMARC su _dmarc.%s: vengono ignorati tutti", len(recs), at)
		return s, nil
	}
	if at != domain {
		s.Add(StatusInfo, "Nessun record su _dmarc.%s: si applica quello del dominio organizzativo %s", domain, org)
	}
	return s, c.evalDMARC(ctx, s, domain, at, recs[0])
}

// evalDMARC checks the DMARC record rec found at _dmarc.<at> for domain
// (at differs from domain when the organizational record is inherited).
// An empty at skips the authorization lookup of external report addresses.
func (c *Checker) evalDMARC(ctx context.Context, s *Section, domain, at, rec string) *DMARCInfo {
	t := parseTags(rec)
	info := &DMARCInfo{Record: rec, FoundAt: at, Pct: 100}
	s.Details = info
	if v, _ := t.get("v"); t.first() != "v" || v != "DMARC1" {
		s.Add(StatusFail, "Il record deve iniziare esattamente con v=DMARC1")
	}

	key := "p"
	p, _ := t.get("p")
	if at != domain {
		if sp, ok := t.get("sp"); ok {
			key, p = "sp", sp
		}
	}
	p = strings.ToLower(p)
	info.Policy = p
	switch p {
	case "reject":
		s.Add(StatusOK, "%s=reject: i messaggi non conformi vengono rifiutati", key)
	case "quarantine":
		s.Add(StatusOK, "%s=quarantine: i messaggi non conformi finiscono nello spam", key)
	case "none":
		s.Add(StatusWarn, "%s=none: solo monitoraggio, nessuna protezione contro lo spoofing", key)
	case "":
		s.Add(StatusFail, "Manca il tag obbligatorio p")
	default:
		s.Add(StatusFail, "Valore non valido %s=%s", key, p)
	}
	if sp, ok := t.get("sp"); ok && at == domain {
		s.Add(StatusInfo, "Policy per i sottodomini: sp=%s", sp)
	}
	if v, ok := t.get("pct"); ok {
		n, err := strconv.Atoi(v)
		switch {
		case err != nil || n < 0 || n > 100:
			s.Add(StatusFail, "pct=%s non valido", v)
		case n < 100:
			info.Pct = n
			s.Add(StatusWarn, "pct=%d: la policy si applica solo al %d%% dei messaggi", n, n)
		}
	}
	if rua, ok := t.get("rua"); ok && rua != "" {
		c.checkReportURIs(ctx, s, at, "rua", rua)
	} else {
		s.Add(StatusWarn, "Manca rua: non ricevi i report aggregati, indispensabili per sapere chi invia a nome del dominio")
	}
	if ruf, ok := t.get("ruf"); ok && ruf != "" {
		s.Add(StatusInfo, "Report forensi (ruf) richiesti: pochi provider li inviano")
		c.checkReportURIs(ctx, s, at, "ruf", ruf)
	}
	if v, _ := t.get("adkim"); v == "s" {
		s.Add(StatusInfo, "Allineamento DKIM strict (adkim=s)")
	}
	if v, _ := t.get("aspf"); v == "s" {
		s.Add(StatusInfo, "Allineamento SPF strict (aspf=s)")
	}
	return info
}

// checkReportURIs validates mailto: URIs and, for external destinations,
// the authorization record <domain>._report._dmarc.<dest> (RFC 7489 §7.1).
func (c *Checker) checkReportURIs(ctx context.Context, s *Section, domain, tag, list string) {
	for _, u := range strings.Split(list, ",") {
		u = strings.TrimSpace(u)
		if len(u) < 7 || !strings.EqualFold(u[:7], "mailto:") {
			s.Add(StatusWarn, "%s: URI non supportato %q (serve mailto:)", tag, u)
			continue
		}
		addr := u[7:]
		if i := strings.IndexByte(addr, '!'); i >= 0 {
			addr = addr[:i]
		}
		_, dest, ok := strings.Cut(addr, "@")
		if !ok || dest == "" {
			s.Add(StatusFail, "%s: indirizzo non valido %q", tag, addr)
			continue
		}
		dest = strings.ToLower(trimDot(dest))
		if domain == "" || orgDomain(dest) == orgDomain(domain) {
			continue
		}
		name := domain + "._report._dmarc." + dest
		recs, err := c.txtWithPrefix(ctx, name, "v=DMARC1")
		if err == nil && len(recs) == 0 {
			s.Add(StatusWarn, "%s: %s è esterno e non autorizza la ricezione dei report (manca TXT \"v=DMARC1\" su %s)", tag, dest, name)
		}
	}
}
