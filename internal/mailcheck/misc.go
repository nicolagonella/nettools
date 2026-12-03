package mailcheck

import (
	"context"
	"strings"
)

func (c *Checker) checkTLSRPT(ctx context.Context, domain string) *Section {
	s := newSection("tls-rpt", "TLS-RPT")
	recs, err := c.txtWithPrefix(ctx, "_smtp._tls."+domain, "v=TLSRPTv1")
	if err != nil {
		s.Add(StatusWarn, "Errore DNS: %v", err)
		return s
	}
	s.Records = recs
	switch {
	case len(recs) == 0:
		s.Add(StatusInfo, "TLS-RPT non configurato: consigliato insieme a MTA-STS per ricevere report sugli errori TLS in consegna")
		return s
	case len(recs) > 1:
		s.Add(StatusFail, "Trovati %d record TLS-RPT: ne è ammesso uno solo", len(recs))
		return s
	}
	evalTLSRPT(s, recs[0])
	return s
}

func evalTLSRPT(s *Section, rec string) {
	rua, _ := parseTags(rec).get("rua")
	if rua == "" {
		s.Add(StatusFail, "Manca il tag obbligatorio rua")
		return
	}
	for _, u := range strings.Split(rua, ",") {
		u = strings.TrimSpace(u)
		l := strings.ToLower(u)
		if !strings.HasPrefix(l, "mailto:") && !strings.HasPrefix(l, "https:") {
			s.Add(StatusFail, "rua %q: sono ammessi solo mailto: e https:", u)
			return
		}
	}
	s.Add(StatusOK, "Report TLS inviati a %s", rua)
}

func (c *Checker) checkBIMI(ctx context.Context, domain string, dm *DMARCInfo) *Section {
	s := newSection("bimi", "BIMI")
	recs, err := c.txtWithPrefix(ctx, "default._bimi."+domain, "v=BIMI1")
	if err != nil {
		s.Add(StatusWarn, "Errore DNS: %v", err)
		return s
	}
	s.Records = recs
	if len(recs) == 0 {
		s.Add(StatusInfo, "BIMI non configurato (facoltativo: mostra il logo del brand nei client che lo supportano)")
		return s
	}
	evalBIMI(s, recs[0], dm)
	return s
}

// evalBIMI checks a BIMI record; dm is the DMARC policy of the domain (nil
// when missing).
func evalBIMI(s *Section, rec string, dm *DMARCInfo) {
	t := parseTags(rec)
	l, _ := t.get("l")
	a, _ := t.get("a")
	if l == "" && a == "" {
		s.Add(StatusInfo, "Record BIMI vuoto: il dominio dichiara di non usare BIMI")
		return
	}
	if !strings.HasPrefix(strings.ToLower(l), "https://") {
		s.Add(StatusFail, "l= deve essere un URL HTTPS a un logo SVG Tiny PS")
	}
	if a == "" {
		s.Add(StatusWarn, "Senza certificato VMC/CMC (a=) Gmail e Apple Mail non mostrano il logo")
	}
	if dm == nil || (dm.Policy != "quarantine" && dm.Policy != "reject") || dm.Pct < 100 {
		s.Add(StatusFail, "BIMI richiede DMARC con p=quarantine o p=reject e pct=100")
	} else if l != "" {
		s.Add(StatusOK, "Record BIMI presente e DMARC a enforcement")
	}
}
