package mailheaders

import (
	"fmt"
	"net/mail"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"strumentiweb/internal/report"
)

// Summary holds the main identification headers, decoded.
type Summary struct {
	From       string `json:"from,omitempty"`
	To         string `json:"to,omitempty"`
	Cc         string `json:"cc,omitempty"`
	Subject    string `json:"subject,omitempty"`
	Date       string `json:"date,omitempty"`
	MessageID  string `json:"message_id,omitempty"`
	ReturnPath string `json:"return_path,omitempty"`
	ReplyTo    string `json:"reply_to,omitempty"`
	Mailer     string `json:"mailer,omitempty"` // X-Mailer or User-Agent
	FromDomain string `json:"from_domain,omitempty"`
}

// Analysis is the result of Analyze. Sections carry the findings; the other
// fields are the raw material shown by the frontend.
type Analysis struct {
	Summary  Summary           `json:"summary"`
	Hops     []Hop             `json:"hops"`
	Auth     []AuthHeader      `json:"auth"`
	DKIM     []DKIMSig         `json:"dkim"`
	ARC      ARCInfo           `json:"arc"`
	Spam     []Field           `json:"spam"`
	OriginIP string            `json:"origin_ip,omitempty"` // newest hop with a public connecting IP
	Fields   int               `json:"fields"`
	Sections []*report.Section `json:"sections"`
}

// maxDelay is the hop delay above which a warning is raised.
const maxDelay = 5 * time.Minute

// Analyze parses the pasted headers and builds the report.
func Analyze(raw string) (*Analysis, error) {
	fields, err := ParseFields(raw)
	if err != nil {
		return nil, err
	}
	h := mailHeader(fields)
	a := &Analysis{Fields: len(fields), Hops: buildHops(h["Received"]), Auth: []AuthHeader{}, DKIM: []DKIMSig{}, Spam: []Field{}}

	a.summary(h)
	a.parseAuth(fields)
	for _, v := range h["Dkim-Signature"] {
		a.DKIM = append(a.DKIM, parseDKIMSig(v))
	}
	a.parseARC(h["Arc-Seal"])
	a.spamFields(fields)
	for i := len(a.Hops) - 1; i >= 0; i-- {
		if a.Hops[i].IP != "" && !a.Hops[i].Private {
			a.OriginIP = a.Hops[i].IP
			break
		}
	}

	a.Sections = []*report.Section{a.summarySection(h), a.hopsSection(), a.authSection(), a.alignSection()}
	if len(a.Spam) > 0 {
		a.Sections = append(a.Sections, a.spamSection())
	}
	return a, nil
}

func first(h mail.Header, k string) string {
	if v := h[k]; len(v) > 0 {
		return v[0]
	}
	return ""
}

func (a *Analysis) summary(h mail.Header) {
	s := &a.Summary
	s.From = decode(first(h, "From"))
	s.To = decode(first(h, "To"))
	s.Cc = decode(first(h, "Cc"))
	s.Subject = decode(first(h, "Subject"))
	s.Date = first(h, "Date")
	s.MessageID = first(h, "Message-Id")
	s.ReturnPath = first(h, "Return-Path")
	s.ReplyTo = decode(first(h, "Reply-To"))
	s.Mailer = first(h, "X-Mailer")
	if s.Mailer == "" {
		s.Mailer = first(h, "User-Agent")
	}
	s.FromDomain = addrDomain(s.From)
}

func (a *Analysis) parseAuth(fields []Field) {
	for _, f := range fields {
		switch strings.ToLower(f.Name) {
		case "authentication-results":
			id, res := parseAuthResults(f.Value)
			a.Auth = append(a.Auth, AuthHeader{Index: len(a.Auth), Header: "Authentication-Results", AuthServID: id, Results: res})
		case "received-spf":
			a.Auth = append(a.Auth, AuthHeader{Index: len(a.Auth), Header: "Received-SPF", Results: []AuthResult{parseReceivedSPF(f.Value)}})
		}
	}
}

func (a *Analysis) parseARC(seals []string) {
	a.ARC.Count = len(seals)
	for _, v := range seals {
		t := parseTagList(v)
		if i, err := strconv.Atoi(t["i"]); err == nil && i > a.ARC.Last {
			a.ARC.Last, a.ARC.CV = i, strings.ToLower(t["cv"])
		}
	}
}

var spamHeaders = map[string]bool{
	"x-spam-status": true, "x-spam-score": true, "x-spam-flag": true, "x-spam-level": true,
	"x-spam-report": true, "x-ms-exchange-organization-scl": true, "x-forefront-antispam-report": true,
	"x-microsoft-antispam": true, "x-rspamd-score": true, "x-rspamd-action": true, "x-rspamd-result": true,
	"x-spamd-result": true, "x-ovh-spamscore": true, "x-proofpoint-spam-details": true,
	"x-mimecast-spam-score": true, "x-barracuda-spam-score": true, "x-barracuda-spam-status": true,
	"x-ms-exchange-organization-authas": true,
}

func (a *Analysis) spamFields(fields []Field) {
	for _, f := range fields {
		if spamHeaders[strings.ToLower(f.Name)] {
			v := f.Value
			if len(v) > 600 {
				v = v[:600] + "…"
			}
			a.Spam = append(a.Spam, Field{Name: f.Name, Value: v})
		}
	}
}

func orgDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return o
	}
	return d
}

// aligned implements DMARC relaxed alignment: same organizational domain.
func aligned(a, b string) bool {
	return a != "" && b != "" && orgDomain(a) == orgDomain(b)
}

var emailInNameRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

func (a *Analysis) summarySection(h mail.Header) *report.Section {
	s := report.New("message", "Messaggio")
	sum := a.Summary
	switch {
	case sum.From == "":
		s.Add(report.StatusFail, "Manca l'header From")
	case sum.FromDomain == "":
		s.Add(report.StatusWarn, "From senza un indirizzo valido: %s", sum.From)
	}
	if len(h["From"]) > 1 {
		s.Add(report.StatusFail, "%d header From: un messaggio valido ne ha uno solo (tecnica usata per lo spoofing)", len(h["From"]))
	}
	if sum.From != "" {
		if addr, err := mail.ParseAddress(sum.From); err == nil && addr.Name != "" {
			if m := emailInNameRe.FindString(addr.Name); m != "" && !strings.EqualFold(m, addr.Address) {
				s.Add(report.StatusWarn, "Il nome visualizzato contiene un indirizzo (%s) diverso da quello reale (%s): tipico del phishing", m, addr.Address)
			}
		}
	}
	if sum.ReplyTo != "" {
		if rd := addrDomain(sum.ReplyTo); rd != "" && sum.FromDomain != "" && !aligned(rd, sum.FromDomain) {
			s.Add(report.StatusWarn, "Reply-To su un dominio diverso dal From (%s ≠ %s): le risposte vanno altrove, verificare che sia voluto", rd, sum.FromDomain)
		}
	}
	if rp := addrDomain(sum.ReturnPath); rp != "" && sum.FromDomain != "" && !aligned(rp, sum.FromDomain) {
		s.Add(report.StatusInfo, "Return-Path su %s, diverso dal From: normale per newsletter e servizi di invio, conta l'allineamento DKIM", rp)
	}
	if sum.Date == "" {
		s.Add(report.StatusWarn, "Manca l'header Date (obbligatorio per la RFC 5322)")
	} else if _, ok := parseDate(sum.Date); !ok {
		s.Add(report.StatusWarn, "Date non interpretabile: %s", sum.Date)
	}
	if sum.MessageID == "" {
		s.Add(report.StatusWarn, "Manca il Message-ID: alcuni filtri antispam lo penalizzano")
	}
	if len(s.Findings) == 0 {
		s.Add(report.StatusOK, "Header di base presenti e coerenti")
	}
	return s
}

func fmtDelay(sec int64) string {
	d := time.Duration(sec) * time.Second
	if d < time.Minute && d > -time.Minute {
		return fmt.Sprintf("%d s", sec)
	}
	return d.String()
}

func (a *Analysis) hopsSection() *report.Section {
	s := report.New("hops", "Percorso (Received)")
	s.Details = a.Hops
	if len(a.Hops) == 0 {
		s.Add(report.StatusWarn, "Nessun header Received: mancano le informazioni sul percorso del messaggio")
		return s
	}
	var firstT, lastT *time.Time
	undated := 0
	for _, hp := range a.Hops {
		label := hp.By
		if label == "" {
			label = fmt.Sprintf("hop %d", hp.N)
		}
		if hp.Time == nil {
			undated++
		} else {
			if firstT == nil {
				firstT = hp.Time
			}
			lastT = hp.Time
		}
		if hp.DelaySec != nil {
			switch d := *hp.DelaySec; {
			case d > int64(maxDelay/time.Second):
				s.Add(report.StatusWarn, "Hop %d (%s): ritardo di %s rispetto al precedente", hp.N, label, fmtDelay(d))
			case d < -60:
				s.Add(report.StatusInfo, "Hop %d (%s): orario precedente al hop prima (%s): orologi dei server non sincronizzati", hp.N, label, fmtDelay(d))
			}
		}
		if hp.IP != "" && !hp.Private && !hp.Encrypted && strings.Contains(strings.ToUpper(hp.With), "SMTP") {
			s.Add(report.StatusWarn, "Hop %d: %s → %s trasferito senza TLS (with %s)", hp.N, hp.IP, label, hp.With)
		}
	}
	s.Add(report.StatusInfo, "%d passaggi", len(a.Hops))
	if firstT != nil && lastT != nil && lastT.After(*firstT) {
		s.Add(report.StatusInfo, "Tempo totale di consegna: %s", fmtDelay(int64(lastT.Sub(*firstT)/time.Second)))
	}
	if undated > 0 {
		s.Add(report.StatusInfo, "%d header Received senza data interpretabile", undated)
	}
	if a.OriginIP != "" {
		s.Add(report.StatusInfo, "IP pubblico più recente che ha consegnato il messaggio: %s (probabile server del mittente o del suo provider)", a.OriginIP)
	}
	if s.Status == report.StatusInfo {
		s.Add(report.StatusOK, "Nessun ritardo anomalo né trasferimento in chiaro")
	}
	return s
}

func resultStatus(method, res string) report.Status {
	switch res {
	case "pass":
		return report.StatusOK
	case "fail", "permerror":
		if method == "arc" {
			return report.StatusWarn
		}
		return report.StatusFail
	case "softfail", "temperror", "neutral", "policy":
		return report.StatusWarn
	case "none":
		if method == "dmarc" || method == "spf" || method == "dkim" {
			return report.StatusWarn
		}
	}
	return report.StatusInfo
}

// receiverAuth returns the topmost Authentication-Results header: the one
// added by the final receiver, the only one that can be trusted.
func (a *Analysis) receiverAuth() *AuthHeader {
	for i := range a.Auth {
		if a.Auth[i].Header == "Authentication-Results" {
			return &a.Auth[i]
		}
	}
	return nil
}

func (a *Analysis) authSection() *report.Section {
	s := report.New("auth", "Autenticazione")
	s.Details = map[string]any{"auth": a.Auth, "dkim": a.DKIM, "arc": a.ARC}
	ar := a.receiverAuth()
	if ar == nil {
		if len(a.Auth) > 0 {
			r := a.Auth[0].Results[0]
			s.Add(resultStatus("spf", r.Result), "Received-SPF: %s", r.Result)
		}
		s.Add(report.StatusWarn, "Nessun header Authentication-Results: il server destinatario non ha registrato l'esito di SPF/DKIM/DMARC")
	} else {
		seen := map[string]bool{}
		for _, r := range ar.Results {
			msg := fmt.Sprintf("%s=%s", r.Method, r.Result)
			switch r.Method {
			case "spf":
				if d := r.Props["smtp.mailfrom"]; d != "" {
					msg += " (mailfrom " + d + ")"
				}
			case "dkim":
				if d := firstNonEmpty(r.Props["header.d"], r.Props["header.i"]); d != "" {
					msg += " (" + d + ")"
				}
			case "dmarc":
				if d := r.Props["header.from"]; d != "" {
					msg += " (from " + d + ")"
				}
			}
			seen[r.Method] = true
			s.Add(resultStatus(r.Method, r.Result), "%s", msg)
		}
		for _, m := range []string{"spf", "dkim", "dmarc"} {
			if !seen[m] {
				s.Add(report.StatusInfo, "%s non riportato da %s", strings.ToUpper(m), ar.AuthServID)
			}
		}
		s.Add(report.StatusInfo, "Esito registrato da %s (header Authentication-Results più in alto)", ar.AuthServID)
		if n := countAR(a.Auth); n > 1 {
			s.Add(report.StatusInfo, "Altri %d header Authentication-Results più in basso: aggiunti da server intermedi o, se precedono il tuo provider, potenzialmente falsificati dal mittente", n-1)
		}
	}
	if len(a.DKIM) == 0 {
		s.Add(report.StatusWarn, "Messaggio senza firma DKIM")
	}
	if a.ARC.Count > 0 {
		st := report.StatusInfo
		if a.ARC.CV == "fail" {
			st = report.StatusWarn
		}
		s.Add(st, "Catena ARC con %d sigilli (ultimo i=%d, cv=%s): il messaggio è passato da intermediari (inoltri, mailing list)", a.ARC.Count, a.ARC.Last, a.ARC.CV)
	}
	return s
}

func countAR(hs []AuthHeader) int {
	n := 0
	for _, h := range hs {
		if h.Header == "Authentication-Results" {
			n++
		}
	}
	return n
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// alignSection checks DMARC relaxed alignment of the SPF domain (Return-Path,
// or smtp.mailfrom) and of the DKIM d= domains with the From domain.
func (a *Analysis) alignSection() *report.Section {
	s := report.New("align", "Allineamento DMARC")
	from := a.Summary.FromDomain
	if from == "" {
		s.Add(report.StatusWarn, "Dominio del From non determinabile: allineamento non verificabile")
		return s
	}
	ar := a.receiverAuth()
	result := func(method string, match func(AuthResult) bool) string {
		if ar == nil {
			return ""
		}
		for _, r := range ar.Results {
			if r.Method == method && (match == nil || match(r)) {
				return r.Result
			}
		}
		return ""
	}

	spfDomain := addrDomain(a.Summary.ReturnPath)
	if spfDomain == "" && ar != nil {
		for _, r := range ar.Results {
			if r.Method == "spf" {
				spfDomain = addrDomain(r.Props["smtp.mailfrom"])
				if spfDomain == "" {
					spfDomain = strings.ToLower(r.Props["smtp.mailfrom"])
				}
				break
			}
		}
	}
	spfRes := result("spf", nil)
	spfOK := false
	switch {
	case spfDomain == "":
		s.Add(report.StatusInfo, "Dominio SPF (Return-Path) non presente")
	case aligned(spfDomain, from):
		spfOK = spfRes == "pass"
		st := report.StatusOK
		if !spfOK {
			st = report.StatusInfo
		}
		s.Add(st, "SPF allineato: %s e %s hanno lo stesso dominio organizzativo%s", spfDomain, from, resultSuffix(spfRes))
	default:
		s.Add(report.StatusInfo, "SPF non allineato: Return-Path su %s, From su %s (con SPF da solo DMARC non passa)", spfDomain, from)
	}

	dkimOK := false
	for i := range a.DKIM {
		d := &a.DKIM[i]
		d.Aligned = aligned(d.Domain, from)
		d.Result = result("dkim", func(r AuthResult) bool {
			hd := strings.ToLower(firstNonEmpty(r.Props["header.d"], strings.TrimPrefix(addrDomainOrSelf(r.Props["header.i"]), "@")))
			sel := r.Props["header.s"]
			return hd == d.Domain && (sel == "" || sel == d.Selector)
		})
		if d.Aligned {
			if d.Result == "pass" {
				dkimOK = true
				s.Add(report.StatusOK, "DKIM allineato e valido: d=%s (selettore %s)", d.Domain, d.Selector)
			} else {
				s.Add(report.StatusInfo, "Firma DKIM allineata d=%s (selettore %s)%s", d.Domain, d.Selector, resultSuffix(d.Result))
			}
		} else {
			s.Add(report.StatusInfo, "Firma DKIM non allineata: d=%s ≠ %s (tipica dei servizi di invio)%s", d.Domain, from, resultSuffix(d.Result))
		}
	}

	switch {
	case ar == nil:
		s.Add(report.StatusInfo, "Senza Authentication-Results si può valutare solo l'allineamento dei domini, non la validità delle firme")
	case spfOK || dkimOK:
		s.Add(report.StatusOK, "Almeno un meccanismo è valido e allineato: DMARC passa")
	default:
		s.Add(report.StatusFail, "Nessun meccanismo valido e allineato con %s: DMARC fallisce", from)
	}
	return s
}

func addrDomainOrSelf(v string) string {
	if d := addrDomain(v); d != "" {
		return d
	}
	return v
}

func resultSuffix(r string) string {
	if r == "" {
		return ""
	}
	return " — esito " + r
}

var (
	sclRe = regexp.MustCompile(`(?i)\bSCL:\s*(-?\d+)`)
	sfvRe = regexp.MustCompile(`(?i)\bSFV:\s*([A-Z]+)`)
	bclRe = regexp.MustCompile(`(?i)\bBCL:\s*(\d+)`)
)

var sfvMeaning = map[string]string{
	"NSPM": "non spam", "SPM": "spam", "SKS": "spam (regola di trasporto)", "SKA": "mittente consentito",
	"SKB": "mittente bloccato", "SKN": "non spam (regola)", "SKI": "posta interna", "SKQ": "rilasciato dalla quarantena",
	"BLK": "mittente bloccato dall'utente", "SFE": "mittente sicuro dell'utente",
}

func (a *Analysis) spamSection() *report.Section {
	s := report.New("spam", "Antispam")
	s.Details = a.Spam
	for _, f := range a.Spam {
		switch strings.ToLower(f.Name) {
		case "x-ms-exchange-organization-scl":
			s.Add(report.StatusInfo, "Microsoft SCL %s (-1 attendibile, 0-1 non spam, 5-6 spam, 9 spam sicuro)", strings.TrimSpace(f.Value))
		case "x-forefront-antispam-report":
			if m := sclRe.FindStringSubmatch(f.Value); m != nil {
				s.Add(report.StatusInfo, "Exchange Online Protection: SCL %s", m[1])
			}
			if m := sfvRe.FindStringSubmatch(f.Value); m != nil {
				msg := sfvMeaning[strings.ToUpper(m[1])]
				if msg == "" {
					msg = "?"
				}
				s.Add(report.StatusInfo, "Exchange Online Protection: SFV %s (%s)", m[1], msg)
			}
		case "x-microsoft-antispam":
			if m := bclRe.FindStringSubmatch(f.Value); m != nil {
				s.Add(report.StatusInfo, "Microsoft BCL %s (bulk: 0 nessuno, 4-7 medio, 8-9 alto)", m[1])
			}
		case "x-spam-status", "x-spam-flag", "x-spam-score", "x-rspamd-score", "x-rspamd-action":
			v := f.Value
			if len(v) > 120 {
				v = v[:120] + "…"
			}
			s.Add(report.StatusInfo, "%s: %s", f.Name, v)
		}
	}
	if len(s.Findings) == 0 {
		s.Add(report.StatusInfo, "Header antispam presenti, vedi dettagli")
	}
	return s
}
