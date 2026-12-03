// Package dnsbl checks IP addresses and domains against DNS block lists
// (and a few allow lists), decoding the return codes of each list.
//
// Several lists answer with special codes when they refuse a query (typically
// because it comes from a public resolver): those are reported as Refused,
// never as a listing.
package dnsbl

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/publicsuffix"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/netguard"
	"strumentiweb/internal/report"
)

// Kind of key a list is queried with.
const (
	KindIP     = "ip"
	KindDomain = "domain"
)

// Result statuses.
const (
	Listed  = "listed"
	Clean   = "clean"
	Refused = "refused"
	Error   = "error"
)

// TestIP is the address every DNSBL lists by convention (RFC 5782 §5):
// it is accepted as a query despite being a loopback address.
var TestIP = netip.MustParseAddr("127.0.0.2")

// decoded is the meaning of one return code.
type decoded struct {
	meaning  string
	severity report.Status // for a listing: fail, warn or info (allow lists: ok)
	refused  bool          // the list refused the query: result not reliable
	invalid  bool          // not a meaningful answer (e.g. IP queried on a domain list)
}

// List is a DNSBL/DNSWL zone.
type List struct {
	Name   string
	Zone   string
	Kind   string
	IPv6   bool // supports IPv6 queries (nibble format)
	Allow  bool // allow list: being listed is good news
	Delist string
	decode func(a netip.Addr) decoded
}

// Code is one A record of a positive answer.
type Code struct {
	Code    string        `json:"code"`
	Meaning string        `json:"meaning"`
	Status  report.Status `json:"status"`
}

// Result is the outcome of one list for one target.
type Result struct {
	List     string        `json:"list"`
	Zone     string        `json:"zone"`
	Kind     string        `json:"kind"`
	Allow    bool          `json:"allow,omitempty"`
	Target   string        `json:"target"`
	Query    string        `json:"query"`
	Status   string        `json:"status"`             // listed, clean, refused, error
	Severity report.Status `json:"severity,omitempty"` // worst code severity when listed
	Codes    []Code        `json:"codes,omitempty"`
	TXT      []string      `json:"txt,omitempty"`
	Delist   string        `json:"delist,omitempty"`
	Error    string        `json:"error,omitempty"`
}

const refusedMsg = "risultato non affidabile: query rifiutata dalla blacklist (resolver pubblico?)"

func generic(meaning string) func(netip.Addr) decoded {
	return func(a netip.Addr) decoded {
		if a.As4()[3] == 2 {
			return decoded{meaning: meaning, severity: report.StatusFail}
		}
		return decoded{meaning: "codice " + a.String(), severity: report.StatusFail}
	}
}

// spamhausRefused covers 127.255.255.252 (typo in zone), .254 (public or
// open resolver) and .255 (too many queries).
func spamhausRefused(a netip.Addr) (decoded, bool) {
	b := a.As4()
	if b[1] == 255 && b[2] == 255 {
		m := map[byte]string{252: "nome della zona errato", 254: "query da resolver pubblico/aperto", 255: "troppe query (limite superato)"}[b[3]]
		if m == "" {
			m = "query rifiutata"
		}
		return decoded{meaning: m, refused: true}, true
	}
	return decoded{}, false
}

func decodeZEN(a netip.Addr) decoded {
	if d, ok := spamhausRefused(a); ok {
		return d
	}
	switch b := a.As4()[3]; {
	case b == 2:
		return decoded{meaning: "SBL: fonte di spam verificata da Spamhaus", severity: report.StatusFail}
	case b == 3:
		return decoded{meaning: "CSS: invio di spam a basso volume (snowshoe)", severity: report.StatusFail}
	case b >= 4 && b <= 7:
		return decoded{meaning: "XBL: host compromesso o infetto (botnet, proxy aperto)", severity: report.StatusFail}
	case b == 9:
		return decoded{meaning: "DROP: rete dirottata o gestita da criminali", severity: report.StatusFail}
	case b == 10:
		return decoded{meaning: "PBL (ISP): indirizzo dinamico/residenziale che non dovrebbe consegnare posta direttamente; per un server di posta è un problema, il provider o il titolare può chiederne la rimozione", severity: report.StatusWarn}
	case b == 11:
		return decoded{meaning: "PBL (Spamhaus): indirizzo che secondo Spamhaus non dovrebbe consegnare posta direttamente; per un server di posta è un problema, si può chiedere la rimozione", severity: report.StatusWarn}
	}
	return decoded{meaning: "codice " + a.String(), severity: report.StatusFail}
}

func decodeDBL(a netip.Addr) decoded {
	if d, ok := spamhausRefused(a); ok {
		return d
	}
	b := a.As4()
	if b[2] != 1 {
		return decoded{meaning: "codice " + a.String(), severity: report.StatusFail}
	}
	switch b[3] {
	case 2:
		return decoded{meaning: "dominio di spam", severity: report.StatusFail}
	case 4:
		return decoded{meaning: "dominio di phishing", severity: report.StatusFail}
	case 5:
		return decoded{meaning: "dominio che distribuisce malware", severity: report.StatusFail}
	case 6:
		return decoded{meaning: "dominio di comando e controllo di botnet", severity: report.StatusFail}
	case 102, 103, 104, 105, 106:
		return decoded{meaning: "dominio legittimo compromesso/abusato", severity: report.StatusFail}
	case 255:
		return decoded{meaning: "query non ammessa (indirizzo IP su lista di domini)", invalid: true}
	}
	return decoded{meaning: "codice " + a.String(), severity: report.StatusFail}
}

func decodeSURBL(a netip.Addr) decoded {
	b := a.As4()[3]
	if b == 1 {
		return decoded{meaning: "query bloccata da SURBL", refused: true}
	}
	var parts []string
	for _, f := range []struct {
		bit  byte
		name string
	}{{8, "phishing"}, {16, "malware"}, {64, "abuso/spam"}, {128, "siti compromessi (cracked)"}} {
		if b&f.bit != 0 {
			parts = append(parts, f.name)
		}
	}
	if len(parts) == 0 {
		return decoded{meaning: "codice " + a.String(), severity: report.StatusFail}
	}
	return decoded{meaning: strings.Join(parts, ", "), severity: report.StatusFail}
}

func decodeURIBL(a netip.Addr) decoded {
	b := a.As4()[3]
	if b == 1 {
		return decoded{meaning: "query bloccata da URIBL (resolver pubblico o troppe query)", refused: true}
	}
	var parts []string
	sev := report.StatusInfo
	if b&2 != 0 {
		parts, sev = append(parts, "black"), report.StatusFail
	}
	if b&8 != 0 {
		parts, sev = append(parts, "red"), report.StatusFail
	}
	if b&4 != 0 {
		parts = append(parts, "grey (mittente di massa)")
		if sev != report.StatusFail {
			sev = report.StatusWarn
		}
	}
	if len(parts) == 0 {
		return decoded{meaning: "codice " + a.String(), severity: report.StatusFail}
	}
	return decoded{meaning: "lista " + strings.Join(parts, ", "), severity: sev}
}

func decodeSpamRATS(a netip.Addr) decoded {
	switch a.As4()[3] {
	case 36:
		return decoded{meaning: "RATS-Dyna: IP dinamico/residenziale", severity: report.StatusWarn}
	case 37:
		return decoded{meaning: "RATS-NoPtr: IP senza PTR o con PTR generico", severity: report.StatusWarn}
	case 38:
		return decoded{meaning: "RATS-Spam: invio di spam osservato", severity: report.StatusFail}
	case 43:
		return decoded{meaning: "RATS-Auth: tentativi di autenticazione abusivi", severity: report.StatusFail}
	}
	return decoded{meaning: "codice " + a.String(), severity: report.StatusFail}
}

// decodeMailspike: 127.0.0.2 is the listing, 10-14 the reputation level
// (L5 worst .. L1) returned alongside.
func decodeMailspike(a netip.Addr) decoded {
	switch b := a.As4()[3]; {
	case b == 2:
		return decoded{meaning: "presente nella blacklist Mailspike", severity: report.StatusFail}
	case b >= 10 && b <= 14:
		lvl := 15 - int(b)
		sev := report.StatusWarn
		if lvl >= 4 {
			sev = report.StatusFail
		}
		return decoded{meaning: fmt.Sprintf("reputazione negativa Mailspike L%d (5 = pessima)", lvl), severity: sev}
	}
	return decoded{meaning: "codice " + a.String(), severity: report.StatusFail}
}

func decodeDNSWL(a netip.Addr) decoded {
	b := a.As4()
	if b[3] == 255 {
		return decoded{meaning: "query rifiutata da dnswl.org (resolver pubblico o troppe query)", refused: true}
	}
	trust := map[byte]string{0: "nessuna", 1: "bassa", 2: "media", 3: "alta"}[b[3]]
	if trust == "" {
		trust = fmt.Sprint(b[3])
	}
	return decoded{meaning: "presente nella lista di fiducia dnswl.org (affidabilità " + trust + ")", severity: report.StatusOK}
}

// IPLists and DomainLists are the default lists. SORBS (closed) and lists
// requiring a key (Abusix, Spamhaus DQS) are not included.
var IPLists = []List{
	{Name: "Spamhaus ZEN", Zone: "zen.spamhaus.org", Kind: KindIP, IPv6: true, Delist: "https://check.spamhaus.org/", decode: decodeZEN},
	{Name: "Barracuda", Zone: "b.barracudacentral.org", Kind: KindIP, Delist: "https://www.barracudacentral.org/rbl/removal-request", decode: generic("presente nella Barracuda Reputation Block List")},
	{Name: "SpamCop", Zone: "bl.spamcop.net", Kind: KindIP, Delist: "https://www.spamcop.net/bl.shtml", decode: generic("segnalato dagli utenti SpamCop (scade da solo in 24 ore senza nuove segnalazioni)")},
	{Name: "UCEPROTECT L1", Zone: "dnsbl-1.uceprotect.net", Kind: KindIP, Delist: "https://www.uceprotect.net/en/rblcheck.php", decode: generic("UCEPROTECT livello 1: IP che ha inviato spam alle loro trappole")},
	{Name: "PSBL", Zone: "psbl.surriel.com", Kind: KindIP, Delist: "https://psbl.org/", decode: generic("Passive Spam Block List: ha inviato spam a trappole")},
	{Name: "Mailspike", Zone: "bl.mailspike.net", Kind: KindIP, Delist: "https://mailspike.org/", decode: decodeMailspike},
	{Name: "s5h", Zone: "all.s5h.net", Kind: KindIP, IPv6: true, Delist: "https://www.s5h.net/rbl/", decode: generic("presente nella lista s5h.net")},
	{Name: "SpamRATS", Zone: "all.spamrats.com", Kind: KindIP, Delist: "https://www.spamrats.com/removal.php", decode: decodeSpamRATS},
	{Name: "DNSWL (allow list)", Zone: "list.dnswl.org", Kind: KindIP, IPv6: true, Allow: true, decode: decodeDNSWL},
}

var DomainLists = []List{
	{Name: "Spamhaus DBL", Zone: "dbl.spamhaus.org", Kind: KindDomain, Delist: "https://check.spamhaus.org/", decode: decodeDBL},
	{Name: "SURBL", Zone: "multi.surbl.org", Kind: KindDomain, Delist: "https://www.surbl.org/surbl-analysis", decode: decodeSURBL},
	{Name: "URIBL", Zone: "multi.uribl.com", Kind: KindDomain, Delist: "https://admin.uribl.com/", decode: decodeURIBL},
}

const (
	queryTimeout = 8 * time.Second
	parallelism  = 16
	// MaxIPs caps the addresses checked for a domain.
	MaxIPs = 6
)

// Checker runs the lookups. DNS should be the local unbound in production:
// public resolvers are refused by Spamhaus, URIBL and others.
type Checker struct {
	DNS dnsq.Resolver
}

// ReverseIP returns the DNSBL key of ip: reversed octets for IPv4,
// reversed nibbles for IPv6 (RFC 5782 §2.1, §2.4).
func ReverseIP(ip netip.Addr) string {
	ip = ip.Unmap()
	rev, _ := dns.ReverseAddr(ip.String())
	rev = strings.TrimSuffix(rev, ".")
	rev = strings.TrimSuffix(rev, ".in-addr.arpa")
	return strings.TrimSuffix(rev, ".ip6.arpa")
}

type job struct {
	list   List
	target string
	key    string
}

// CheckIPs checks every address against the IP lists that support its family.
func (c *Checker) CheckIPs(ctx context.Context, ips []netip.Addr) []Result {
	var jobs []job
	for _, ip := range ips {
		ip = ip.Unmap()
		for _, l := range IPLists {
			if ip.Is6() && !l.IPv6 {
				continue
			}
			jobs = append(jobs, job{l, ip.String(), ReverseIP(ip)})
		}
	}
	return c.run(ctx, jobs)
}

// CheckDomain checks a domain against the domain lists. Spamhaus DBL is
// queried with the name as given (it can list subdomains), SURBL and URIBL
// with the registered domain as their documentation requires.
func (c *Checker) CheckDomain(ctx context.Context, domain string) []Result {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	reg := domain
	if o, err := publicsuffix.EffectiveTLDPlusOne(domain); err == nil {
		reg = o
	}
	var jobs []job
	for _, l := range DomainLists {
		key := reg
		if l.Zone == "dbl.spamhaus.org" {
			key = domain
		}
		jobs = append(jobs, job{l, domain, key})
	}
	return c.run(ctx, jobs)
}

func (c *Checker) run(ctx context.Context, jobs []job) []Result {
	out := make([]Result, len(jobs))
	sem := make(chan struct{}, parallelism)
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = c.lookup(ctx, j)
		})
	}
	wg.Wait()
	return out
}

var loopback8 = netip.MustParsePrefix("127.0.0.0/8")

func (c *Checker) lookup(ctx context.Context, j job) Result {
	l := j.list
	r := Result{List: l.Name, Zone: l.Zone, Kind: l.Kind, Allow: l.Allow, Target: j.target, Query: j.key + "." + l.Zone}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()

	res, err := c.DNS.Query(ctx, r.Query, dns.TypeA)
	if err != nil {
		r.Status, r.Error = Error, errMessage(err)
		return r
	}
	switch res.Rcode {
	case "NXDOMAIN":
		r.Status = Clean
		return r
	case "NOERROR":
	case "REFUSED":
		r.Status, r.Error = Refused, refusedMsg+" (rcode REFUSED)"
		return r
	default:
		r.Status, r.Error = Error, "risposta DNS "+res.Rcode
		return r
	}
	vals := res.Values("A")
	if len(vals) == 0 {
		r.Status = Clean
		return r
	}

	refused, invalid := false, false
	sev := report.StatusInfo
	for _, v := range vals {
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is4() || !loopback8.Contains(a) {
			// Not a DNSBL answer: typically a resolver that rewrites NXDOMAIN.
			r.Status, r.Error = Error, fmt.Sprintf("risposta anomala %s (non in 127.0.0.0/8): il resolver potrebbe reindirizzare le risposte NXDOMAIN", v)
			return r
		}
		d := l.decode(a)
		st := d.severity
		switch {
		case d.refused:
			refused, st = true, report.StatusWarn
		case d.invalid:
			invalid, st = true, report.StatusInfo
		}
		r.Codes = append(r.Codes, Code{Code: v, Meaning: d.meaning, Status: st})
		sev = report.Worst(sev, d.severity)
	}
	switch {
	case refused:
		r.Status, r.Error = Refused, refusedMsg
		return r
	case invalid:
		r.Status, r.Error = Error, r.Codes[0].Meaning
		return r
	}
	r.Status, r.Severity = Listed, sev
	if !l.Allow {
		r.Delist = l.Delist
	}
	if txt, err := c.DNS.Query(ctx, r.Query, dns.TypeTXT); err == nil {
		r.TXT = txt.Values("TXT")
	}
	return r
}

func errMessage(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return err.Error()
}

// Target is an address checked for a domain, with where it came from.
type Target struct {
	IP     string `json:"ip"`
	Source string `json:"source"` // e.g. "MX mx1.example.com" or "A example.com"
}

// Report is the result of Check.
type Report struct {
	Query   string          `json:"query"`
	Kind    string          `json:"kind"` // ip or domain
	IPs     []Target        `json:"ips,omitempty"`
	Results []Result        `json:"results"`
	Section *report.Section `json:"section"`
}

// ParseQuery validates the user input: a public IP (or TestIP) or a domain.
func ParseQuery(q string) (ip netip.Addr, domain string, err error) {
	q = strings.TrimSpace(q)
	if a, err := netip.ParseAddr(q); err == nil {
		a = a.Unmap()
		if a.Zone() != "" || (!netguard.IsPublic(a) && a != TestIP) {
			return netip.Addr{}, "", errors.New("indirizzo privato o riservato: le blacklist elencano solo IP pubblici")
		}
		return a, "", nil
	}
	d, err := dnsq.NormalizeName(q)
	if err != nil || !strings.Contains(d, ".") || strings.Contains(d, "*") {
		return netip.Addr{}, "", errors.New("serve un indirizzo IP o un nome di dominio valido")
	}
	return netip.Addr{}, d, nil
}

// Check runs the whole lookup for an IP or a domain. For a domain it also
// checks the addresses of its MX hosts and of the domain itself (A/AAAA),
// at most MaxIPs of them.
func (c *Checker) Check(ctx context.Context, q string) (*Report, error) {
	ip, domain, err := ParseQuery(q)
	if err != nil {
		return nil, err
	}
	if ip.IsValid() {
		rep := &Report{Query: ip.String(), Kind: KindIP, Results: c.CheckIPs(ctx, []netip.Addr{ip})}
		rep.Section = BuildSection("blacklist", "Blacklist", rep.Results)
		return rep, nil
	}

	rep := &Report{Query: domain, Kind: KindDomain}
	var (
		domRes  []Result
		targets []Target
		notes   []string
		wg      sync.WaitGroup
	)
	wg.Go(func() { domRes = c.CheckDomain(ctx, domain) })
	wg.Go(func() { targets, notes = c.domainIPs(ctx, domain) })
	wg.Wait()

	addrs := make([]netip.Addr, len(targets))
	for i, t := range targets {
		addrs[i] = netip.MustParseAddr(t.IP)
	}
	rep.IPs = targets
	rep.Results = append(domRes, c.CheckIPs(ctx, addrs)...)
	rep.Section = BuildSection("blacklist", "Blacklist", rep.Results)
	for _, n := range notes {
		rep.Section.Add(report.StatusInfo, "%s", n)
	}
	if len(targets) == 0 {
		rep.Section.Add(report.StatusInfo, "Nessun indirizzo pubblico trovato per gli MX o per il dominio: controllate solo le liste di domini")
	}
	return rep, nil
}

// domainIPs collects the unique public addresses of the MX hosts (in
// preference order) and then of the domain itself.
func (c *Checker) domainIPs(ctx context.Context, domain string) ([]Target, []string) {
	var (
		out   []Target
		notes []string
		seen  = map[netip.Addr]bool{}
	)
	addHost := func(host, source string) {
		for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
			res, err := c.DNS.Query(ctx, host, qt)
			if err != nil {
				continue
			}
			for _, v := range res.Values(dnsq.TypeName(qt)) {
				a, err := netip.ParseAddr(v)
				if err != nil || seen[a] {
					continue
				}
				seen[a] = true
				if !netguard.IsPublic(a) {
					notes = append(notes, fmt.Sprintf("%s (%s) è un indirizzo privato/riservato: non controllato", v, source))
					continue
				}
				if len(out) >= MaxIPs {
					continue
				}
				out = append(out, Target{IP: a.String(), Source: source})
			}
		}
	}
	if res, err := c.DNS.Query(ctx, domain, dns.TypeMX); err == nil {
		for _, h := range SortMX(res.Values("MX")) {
			if h != "." {
				addHost(h, "MX "+h)
			}
		}
	}
	addHost(domain, "A/AAAA "+domain)
	if len(seen) > MaxIPs {
		notes = append(notes, fmt.Sprintf("Controllati solo i primi %d indirizzi su %d", MaxIPs, len(seen)))
	}
	return out, notes
}

// SortMX parses "pref host." MX values and returns the host names (without
// trailing dot) ordered by preference, without duplicates.
func SortMX(vals []string) []string {
	type mx struct {
		pref int
		host string
	}
	var list []mx
	for _, v := range vals {
		var m mx
		if _, err := fmt.Sscanf(v, "%d %s", &m.pref, &m.host); err == nil {
			list = append(list, m)
		}
	}
	for i := 1; i < len(list); i++ {
		for j := i; j > 0 && list[j].pref < list[j-1].pref; j-- {
			list[j], list[j-1] = list[j-1], list[j]
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range list {
		h := strings.ToLower(strings.TrimSuffix(m.host, "."))
		if h == "" {
			h = "."
		}
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}

// BuildSection summarizes results as report findings. A block-list listing is
// fail (or warn for PBL-like codes), a refused query is warn, an allow-list
// listing is ok.
func BuildSection(id, title string, results []Result) *report.Section {
	s := report.New(id, title)
	s.Details = results
	var block, listed, refused, errs int
	for _, r := range results {
		if !r.Allow {
			block++
		}
		switch r.Status {
		case Listed:
			var meanings []string
			for _, c := range r.Codes {
				meanings = append(meanings, c.Meaning)
			}
			if r.Allow {
				s.Add(report.StatusOK, "%s: %s", r.Target, strings.Join(meanings, "; "))
				continue
			}
			listed++
			s.Add(r.Severity, "%s è listato in %s: %s", r.Target, r.List, strings.Join(meanings, "; "))
		case Refused:
			if r.Allow {
				s.Add(report.StatusInfo, "%s su %s: %s", r.Target, r.List, refusedMsg)
				continue
			}
			refused++
			s.Add(report.StatusWarn, "%s su %s: %s", r.Target, r.List, refusedMsg)
		case Error:
			if !r.Allow {
				errs++
			}
			s.Add(report.StatusInfo, "%s su %s: errore (%s)", r.Target, r.List, r.Error)
		}
	}
	checked := block - refused - errs
	switch {
	case block == 0:
	case listed == 0 && checked > 0:
		s.Add(report.StatusOK, "Non listato in nessuna delle %d verifiche affidabili", checked)
	case listed > 0:
		s.Add(report.StatusInfo, "Listato in %d verifiche su %d", listed, block)
	}
	return s
}
