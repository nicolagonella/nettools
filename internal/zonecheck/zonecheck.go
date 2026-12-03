// Package zonecheck builds the health report of a DNS zone: delegation from
// the parent, authoritative servers (lame, open recursion), SOA consistency,
// network redundancy, zone transfer and DNSSEC chain.
//
// Recursive lookups go through dnsq.Resolver; queries to the authoritative
// servers go through the injectable Exchange/Transfer functions, which in
// production refuse non-public addresses (see netguard).
package zonecheck

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/netguard"
	"strumentiweb/internal/report"
)

type (
	Exchanger  func(ctx context.Context, server string, m *dns.Msg) (*dns.Msg, time.Duration, error)
	Transferer func(ctx context.Context, server, zone string) (int, error)
)

// Checker holds the network dependencies; tests replace them with fakes.
type Checker struct {
	DNS      dnsq.Resolver
	Exchange Exchanger
	Transfer Transferer
	IPv6     func() bool
	Now      func() time.Time
}

func New(res dnsq.Resolver) *Checker {
	return &Checker{DNS: res, Exchange: Exchange, Transfer: AXFR, IPv6: HaveIPv6, Now: time.Now}
}

type Report struct {
	Domain     string            `json:"domain"`
	Zone       string            `json:"zone"`
	ParentZone string            `json:"parent_zone,omitempty"`
	Sections   []*report.Section `json:"sections"`
	DurationMs int64             `json:"duration_ms"`
}

// ErrNotFound means the name does not exist (NXDOMAIN).
var ErrNotFound = errors.New("il dominio non esiste (NXDOMAIN)")

// maxAddrs caps the number of authoritative addresses probed.
const maxAddrs = 20

// NSHost is one name server of the zone, as seen from the parent and the zone.
type NSHost struct {
	Host     string   `json:"host"`
	InParent bool     `json:"in_parent"`
	InZone   bool     `json:"in_zone"`
	Glue     []string `json:"glue,omitempty"`
	Addrs    []string `json:"addrs"`
}

// Probe is the outcome of the direct queries to one address of one NS.
type Probe struct {
	Host      string `json:"host"`
	IP        string `json:"ip"`
	Skipped   string `json:"skipped,omitempty"`
	Error     string `json:"error,omitempty"`
	Rcode     string `json:"rcode,omitempty"`
	AA        bool   `json:"aa"`
	Serial    uint32 `json:"serial,omitempty"`
	RTTms     int64  `json:"rtt_ms"`
	Recursion bool   `json:"recursion"`
	AXFR      string `json:"axfr,omitempty"`
	AXFROpen  bool   `json:"axfr_open"`

	ok    bool // answered authoritatively with a SOA
	soa   *dns.SOA
	ns    []string
	isV6  bool
	isPub bool
}

type state struct {
	zone, parent  string
	parentServer  string
	parentNS      []string
	parentErr     string
	glue          map[string][]netip.Addr
	ds            []*dns.DS
	dsFromParent  bool
	recursiveNS   []string
	resolverSOA   *dnsq.Result
	resolverError string
	hosts         []*NSHost
	probes        []*Probe
	haveV6        bool
}

func (c *Checker) Check(ctx context.Context, domain string) (*Report, error) {
	start := time.Now()
	domain = dns.Fqdn(strings.ToLower(domain))
	st := &state{glue: map[string][]netip.Addr{}, haveV6: c.IPv6 != nil && c.IPv6()}

	notes := []string{}
	zone, soaRes, err := c.findZone(ctx, domain)
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, err
	case err != nil:
		// SERVFAIL and the like: carry on assuming the name is a zone, the
		// direct queries will tell more (typically a broken DNSSEC chain).
		zone = domain
		st.resolverError = err.Error()
	case zone != domain:
		notes = append(notes, fmt.Sprintf("%s non è l'apice di una zona: analizzo la zona %s", strings.TrimSuffix(domain, "."), strings.TrimSuffix(zone, ".")))
	}
	if dns.CountLabel(zone) < 2 {
		return nil, fmt.Errorf("la zona %s è di primo livello: non supportata", zone)
	}
	st.zone, st.resolverSOA = zone, soaRes

	c.queryParent(ctx, st)
	if res, err := c.DNS.Query(ctx, zone, dns.TypeNS); err == nil {
		for _, v := range res.Values("NS") {
			st.recursiveNS = appendUnique(st.recursiveNS, strings.ToLower(dns.Fqdn(v)))
		}
	}
	if len(st.ds) == 0 && !st.dsFromParent {
		if res, err := c.DNS.Query(ctx, zone, dns.TypeDS); err == nil {
			st.ds = parseDS(res)
		}
	}

	c.resolveHosts(ctx, st)
	c.probeAll(ctx, st)

	r := &Report{Domain: strings.TrimSuffix(domain, "."), Zone: strings.TrimSuffix(zone, "."), ParentZone: st.parent}
	deleg := c.delegationSection(st)
	for _, n := range notes {
		deleg.Add(report.StatusInfo, "%s", n)
	}
	r.Sections = []*report.Section{
		deleg,
		serversSection(st),
		c.soaSection(st),
		networkSection(st),
		axfrSection(st),
		c.dnssecSection(ctx, st),
	}
	r.DurationMs = time.Since(start).Milliseconds()
	return r, nil
}

// findZone returns the apex of the zone containing name, using the SOA
// in the answer (name is an apex) or in the authority section.
func (c *Checker) findZone(ctx context.Context, name string) (string, *dnsq.Result, error) {
	res, err := c.DNS.Query(ctx, name, dns.TypeSOA)
	if err != nil {
		return "", nil, fmt.Errorf("errore del resolver: %w", err)
	}
	switch res.Rcode {
	case "NOERROR":
	case "NXDOMAIN":
		return "", res, ErrNotFound
	default:
		return "", res, fmt.Errorf("il resolver risponde %s per %s", res.Rcode, name)
	}
	for _, rr := range res.Answer {
		if rr.Type == "SOA" {
			return strings.ToLower(dns.Fqdn(rr.Name)), res, nil
		}
	}
	for _, rr := range res.Authority {
		if rr.Type == "SOA" {
			return strings.ToLower(dns.Fqdn(rr.Name)), res, nil
		}
	}
	return "", res, fmt.Errorf("nessun SOA trovato per %s", name)
}

func parentOf(name string) string {
	i := strings.IndexByte(name, '.')
	if i < 0 || i == len(name)-1 {
		return "."
	}
	return name[i+1:]
}

// queryParent asks the parent zone's servers for the delegation (NS, glue)
// and the DS RRset.
func (c *Checker) queryParent(ctx context.Context, st *state) {
	parent, _, err := c.findZone(ctx, parentOf(st.zone))
	if err != nil {
		st.parentErr = "zona padre non trovata: " + err.Error()
		return
	}
	st.parent = strings.TrimSuffix(parent, ".")
	res, err := c.DNS.Query(ctx, parent, dns.TypeNS)
	if err != nil {
		st.parentErr = "NS della zona padre non trovati: " + err.Error()
		return
	}
	var servers []string
	for _, h := range res.Values("NS") {
		if len(servers) >= 3 {
			break
		}
		if a := c.lookupAddrs(ctx, h, false); len(a) > 0 {
			servers = append(servers, netip.AddrPortFrom(a[0], 53).String()+"|"+strings.TrimSuffix(h, "."))
		}
	}
	if len(servers) == 0 {
		st.parentErr = "nessun server della zona padre raggiungibile"
		return
	}
	var lastErr error
	for _, s := range servers {
		addr, host, _ := strings.Cut(s, "|")
		resp, _, err := c.Exchange(ctx, addr, newQuery(st.zone, dns.TypeNS, false, false))
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Rcode == dns.RcodeNameError {
			st.parentServer = host
			st.parentErr = fmt.Sprintf("la zona padre (%s) risponde NXDOMAIN: dominio non delegato", host)
			return
		}
		if resp.Rcode != dns.RcodeSuccess {
			lastErr = fmt.Errorf("%s risponde %s", host, dns.RcodeToString[resp.Rcode])
			continue
		}
		st.parentServer = host
		for _, rr := range append(append([]dns.RR{}, resp.Ns...), resp.Answer...) {
			if ns, ok := rr.(*dns.NS); ok && strings.EqualFold(ns.Hdr.Name, st.zone) {
				st.parentNS = appendUnique(st.parentNS, strings.ToLower(ns.Ns))
			}
		}
		for _, rr := range resp.Extra {
			name := strings.ToLower(rr.Header().Name)
			switch v := rr.(type) {
			case *dns.A:
				if a, ok := netip.AddrFromSlice(v.A.To4()); ok {
					st.glue[name] = append(st.glue[name], a)
				}
			case *dns.AAAA:
				if a, ok := netip.AddrFromSlice(v.AAAA); ok {
					st.glue[name] = append(st.glue[name], a)
				}
			}
		}
		// The parent is authoritative for the DS RRset.
		if dsResp, _, err := c.Exchange(ctx, addr, newQuery(st.zone, dns.TypeDS, true, false)); err == nil && dsResp.Rcode == dns.RcodeSuccess {
			st.dsFromParent = true
			for _, rr := range dsResp.Answer {
				if ds, ok := rr.(*dns.DS); ok {
					st.ds = append(st.ds, ds)
				}
			}
		}
		if len(st.parentNS) == 0 {
			st.parentErr = fmt.Sprintf("%s non restituisce NS per la zona", host)
		}
		return
	}
	st.parentErr = fmt.Sprintf("nessuna risposta dai server della zona padre: %v", lastErr)
}

func newQuery(name string, qtype uint16, do, rd bool) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = rd
	m.SetEdns0(4096, do)
	return m
}

func (c *Checker) lookupAddrs(ctx context.Context, host string, v6 bool) []netip.Addr {
	var out []netip.Addr
	types := []uint16{dns.TypeA}
	if v6 {
		types = append(types, dns.TypeAAAA)
	}
	for _, t := range types {
		res, err := c.DNS.Query(ctx, host, t)
		if err != nil {
			continue
		}
		for _, v := range res.Values(dnsq.TypeName(t)) {
			if a, err := netip.ParseAddr(v); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

func (c *Checker) resolveHosts(ctx context.Context, st *state) {
	names := slices.Clone(st.parentNS)
	for _, h := range st.recursiveNS {
		names = appendUnique(names, h)
	}
	slices.Sort(names)
	st.hosts = make([]*NSHost, len(names))
	var wg sync.WaitGroup
	for i, h := range names {
		n := &NSHost{Host: strings.TrimSuffix(h, "."), InParent: slices.Contains(st.parentNS, h), Addrs: []string{}}
		st.hosts[i] = n
		wg.Go(func() {
			addrs := slices.Clone(st.glue[h])
			for _, g := range st.glue[h] {
				n.Glue = append(n.Glue, g.String())
			}
			for _, a := range c.lookupAddrs(ctx, h, true) {
				if !slices.Contains(addrs, a) {
					addrs = append(addrs, a)
				}
			}
			for _, a := range addrs {
				n.Addrs = append(n.Addrs, a.String())
			}
		})
	}
	wg.Wait()
}

// unrelatedName returns a name outside the zone, used to detect open recursion.
func unrelatedName(zone string) string {
	for _, n := range []string{"www.iana.org.", "www.wikipedia.org."} {
		if !dns.IsSubDomain(zone, n) {
			return n
		}
	}
	return "www.example.net."
}

func (c *Checker) probeAll(ctx context.Context, st *state) {
	for _, h := range st.hosts {
		for _, ip := range h.Addrs {
			if len(st.probes) >= maxAddrs {
				break
			}
			a := netip.MustParseAddr(ip)
			p := &Probe{Host: h.Host, IP: ip, isV6: a.Is6() && !a.Is4In6(), isPub: netguard.IsPublic(a)}
			switch {
			case !p.isPub:
				p.Skipped = "indirizzo privato o riservato: non interrogato"
			case p.isV6 && !st.haveV6:
				p.Skipped = "IPv6 non disponibile su questo server: non interrogato"
			}
			st.probes = append(st.probes, p)
		}
	}
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, p := range st.probes {
		if p.Skipped != "" {
			continue
		}
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			c.probe(ctx, st.zone, p)
		})
	}
	wg.Wait()
}

func (c *Checker) probe(ctx context.Context, zone string, p *Probe) {
	addr := netip.AddrPortFrom(netip.MustParseAddr(p.IP), 53).String()
	resp, rtt, err := c.Exchange(ctx, addr, newQuery(zone, dns.TypeSOA, false, false))
	if err != nil {
		p.Error = "nessuna risposta: " + err.Error()
		return
	}
	p.RTTms = rtt.Milliseconds()
	p.Rcode = dns.RcodeToString[resp.Rcode]
	p.AA = resp.Authoritative
	for _, rr := range resp.Answer {
		if soa, ok := rr.(*dns.SOA); ok && strings.EqualFold(soa.Hdr.Name, zone) {
			p.soa, p.Serial = soa, soa.Serial
		}
	}
	switch {
	case resp.Rcode != dns.RcodeSuccess:
		p.Error = "risponde " + p.Rcode
	case !resp.Authoritative:
		p.Error = "risposta non autoritativa (lame)"
	case p.soa == nil:
		p.Error = "nessun SOA nella risposta"
	default:
		p.ok = true
	}

	if p.ok {
		if r, _, err := c.Exchange(ctx, addr, newQuery(zone, dns.TypeNS, false, false)); err == nil && r.Authoritative {
			for _, rr := range r.Answer {
				if ns, ok := rr.(*dns.NS); ok {
					p.ns = appendUnique(p.ns, strings.ToLower(ns.Ns))
				}
			}
			slices.Sort(p.ns)
		}
	}

	if r, _, err := c.Exchange(ctx, addr, newQuery(unrelatedName(zone), dns.TypeA, false, true)); err == nil {
		p.Recursion = r.RecursionAvailable && !r.Authoritative && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0
	}

	if c.Transfer != nil {
		n, err := c.Transfer(ctx, addr, zone)
		if err != nil {
			p.AXFR = "rifiutato (" + err.Error() + ")"
		} else {
			p.AXFROpen = true
			p.AXFR = fmt.Sprintf("consentito (%d record)", n)
			if n >= maxAXFRRecords {
				p.AXFR = fmt.Sprintf("consentito (oltre %d record)", n)
			}
		}
	}
}

func appendUnique(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

func trimDots(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[i] = strings.TrimSuffix(v, ".")
	}
	return out
}

// diff returns the elements of a not in b.
func diff(a, b []string) []string {
	var out []string
	for _, v := range a {
		if !slices.Contains(b, v) {
			out = append(out, v)
		}
	}
	return out
}

func (c *Checker) delegationSection(st *state) *report.Section {
	s := report.New("delega", "Delega NS")
	s.Details = st.hosts

	// NS set published by the zone itself: the most common one among the
	// authoritative answers.
	var childNS []string
	sets := map[string]int{}
	for _, p := range st.probes {
		if len(p.ns) > 0 {
			sets[strings.Join(p.ns, " ")]++
		}
	}
	best := 0
	for k, n := range sets {
		if n > best || n == best && k < strings.Join(childNS, " ") {
			best, childNS = n, strings.Fields(k)
		}
	}
	if len(childNS) == 0 {
		childNS = st.recursiveNS
	}
	for _, h := range st.hosts {
		h.InZone = slices.Contains(childNS, h.Host+".")
	}

	if st.parentErr != "" {
		s.Add(report.StatusFail, "%s", st.parentErr)
	} else {
		s.Add(report.StatusOK, "Delega nella zona padre %s (interrogato %s): %s", st.parent, st.parentServer, strings.Join(trimDots(st.parentNS), ", "))
	}
	if len(sets) > 1 {
		s.Add(report.StatusWarn, "I server autoritativi restituiscono insiemi NS diversi")
	}
	if len(st.parentNS) > 0 && len(childNS) > 0 {
		onlyP, onlyC := diff(st.parentNS, childNS), diff(childNS, st.parentNS)
		if len(onlyP)+len(onlyC) == 0 {
			s.Add(report.StatusOK, "Gli NS della zona padre coincidono con quelli della zona")
		} else {
			if len(onlyP) > 0 {
				s.Add(report.StatusWarn, "NS presenti solo nella zona padre: %s", strings.Join(trimDots(onlyP), ", "))
			}
			if len(onlyC) > 0 {
				s.Add(report.StatusWarn, "NS presenti solo nella zona: %s", strings.Join(trimDots(onlyC), ", "))
			}
		}
	}
	for _, h := range st.hosts {
		fq := h.Host + "."
		if len(h.Addrs) == 0 {
			s.Add(report.StatusFail, "%s non ha indirizzi (A/AAAA)", h.Host)
		}
		if h.InParent && dns.IsSubDomain(st.zone, fq) && len(h.Glue) == 0 {
			s.Add(report.StatusFail, "%s è interno alla zona ma la zona padre non fornisce glue", h.Host)
		}
	}
	if st.resolverError != "" {
		s.Add(report.StatusFail, "Risoluzione ricorsiva fallita: %s", st.resolverError)
	}
	return s
}

func serversSection(st *state) *report.Section {
	s := report.New("server", "Server autoritativi")
	s.Details = st.probes
	good, tried, noV6 := 0, 0, 0
	for _, p := range st.probes {
		switch {
		case p.Skipped != "":
			if p.isV6 && p.isPub {
				noV6++
			} else {
				s.Add(report.StatusWarn, "%s (%s): %s", p.Host, p.IP, p.Skipped)
			}
			continue
		case p.ok:
			good++
		default:
			s.Add(report.StatusFail, "%s (%s): %s", p.Host, p.IP, p.Error)
		}
		tried++
		if p.Recursion {
			s.Add(report.StatusWarn, "%s (%s) consente la ricorsione a chiunque (open resolver)", p.Host, p.IP)
		}
	}
	if noV6 > 0 {
		s.Add(report.StatusInfo, "%d indirizzi IPv6 non interrogati: questo server non ha connettività IPv6", noV6)
	}
	switch {
	case tried == 0:
		s.Add(report.StatusFail, "Nessun server autoritativo interrogabile")
	case good == tried:
		s.Add(report.StatusOK, "Tutti i %d indirizzi interrogati rispondono in modo autoritativo", tried)
	}
	return s
}

type soaRow struct {
	Host   string `json:"host"`
	IP     string `json:"ip"`
	Serial uint32 `json:"serial"`
	RTTms  int64  `json:"rtt_ms"`
}

func (c *Checker) soaSection(st *state) *report.Section {
	s := report.New("soa", "SOA")
	rows := []soaRow{}
	serials := map[uint32]bool{}
	var soa *dns.SOA
	for _, p := range st.probes {
		if !p.ok {
			continue
		}
		if soa == nil {
			soa = p.soa
		}
		serials[p.Serial] = true
		rows = append(rows, soaRow{p.Host, p.IP, p.Serial, p.RTTms})
	}
	s.Details = rows
	if soa == nil {
		s.Add(report.StatusFail, "Nessun SOA ottenuto dai server autoritativi")
		return s
	}
	s.Records = []string{soa.String()}
	if len(serials) > 1 {
		s.Add(report.StatusWarn, "Seriali SOA diversi tra i server: zona non sincronizzata (o aggiornamento in corso)")
	} else {
		s.Add(report.StatusOK, "Seriale %d uguale su tutti i server", soa.Serial)
	}
	soaTimers(s, soa)
	return s
}

func dur(sec uint32) string {
	return human(time.Duration(sec) * time.Second)
}

// human formats a duration as "2 giorni 3 ore", "40 minuti", ...
func human(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%d secondi", int(d.Seconds()))
	}
	units := []struct {
		d          time.Duration
		one, other string
	}{{24 * time.Hour, "giorno", "giorni"}, {time.Hour, "ora", "ore"}, {time.Minute, "minuto", "minuti"}}
	var parts []string
	for _, u := range units {
		if n := d / u.d; n > 0 && len(parts) < 2 {
			name := u.other
			if n == 1 {
				name = u.one
			}
			parts = append(parts, fmt.Sprintf("%d %s", n, name))
			d -= n * u.d
		}
	}
	return strings.Join(parts, " ")
}

// soaTimers compares the SOA timers with the RFC 1912 recommendations.
func soaTimers(s *report.Section, soa *dns.SOA) {
	before := len(s.Findings)
	if soa.Refresh < 1200 || soa.Refresh > 43200 {
		s.Add(report.StatusInfo, "Refresh %s: RFC 1912 consiglia tra 20 minuti e 12 ore", dur(soa.Refresh))
	}
	if soa.Retry >= soa.Refresh {
		s.Add(report.StatusWarn, "Retry (%s) dovrebbe essere minore di refresh (%s)", dur(soa.Retry), dur(soa.Refresh))
	}
	if soa.Expire < 604800 {
		s.Add(report.StatusWarn, "Expire %s troppo basso: RFC 1912 consiglia 2-4 settimane", dur(soa.Expire))
	} else if soa.Expire > 2419200 {
		s.Add(report.StatusInfo, "Expire %s oltre le 4 settimane consigliate da RFC 1912", dur(soa.Expire))
	}
	if soa.Expire <= soa.Refresh+soa.Retry {
		s.Add(report.StatusWarn, "Expire (%s) dovrebbe superare refresh + retry", dur(soa.Expire))
	}
	if soa.Minttl > 86400 {
		s.Add(report.StatusWarn, "TTL negativo (minimum) %s: oltre 1 giorno (RFC 2308)", dur(soa.Minttl))
	} else if soa.Minttl > 10800 {
		s.Add(report.StatusInfo, "TTL negativo (minimum) %s: di solito si usano 1-3 ore", dur(soa.Minttl))
	}
	if len(s.Findings) == before {
		s.Add(report.StatusOK, "Timer SOA nei valori consigliati (refresh %s, retry %s, expire %s, minimum %s)",
			dur(soa.Refresh), dur(soa.Retry), dur(soa.Expire), dur(soa.Minttl))
	}
}

func networkSection(st *state) *report.Section {
	s := report.New("rete", "Ridondanza")
	if n := len(st.hosts); n < 2 {
		s.Add(report.StatusWarn, "Solo %d name server: ne servono almeno 2 (RFC 2182)", n)
	} else {
		s.Add(report.StatusOK, "%d name server", n)
	}
	nets := map[netip.Prefix]bool{}
	v6 := false
	for _, h := range st.hosts {
		for _, ip := range h.Addrs {
			a := netip.MustParseAddr(ip).Unmap()
			if !netguard.IsPublic(a) {
				continue
			}
			bits := 24
			if a.Is6() {
				bits, v6 = 48, true
			}
			p, _ := a.Prefix(bits)
			nets[p] = true
		}
	}
	list := make([]string, 0, len(nets))
	for p := range nets {
		list = append(list, p.String())
	}
	slices.Sort(list)
	switch {
	case len(nets) == 0:
		s.Add(report.StatusFail, "Nessun indirizzo pubblico per i name server")
	case len(nets) == 1:
		s.Add(report.StatusWarn, "Tutti i name server sono nella stessa rete (%s): nessuna ridondanza geografica/di rete", list[0])
	default:
		s.Add(report.StatusOK, "Name server su %d reti diverse (/24 IPv4, /48 IPv6): %s", len(nets), strings.Join(list, ", "))
	}
	if !v6 {
		s.Add(report.StatusInfo, "Nessun name server raggiungibile via IPv6")
	}
	return s
}

type axfrRow struct {
	Host   string `json:"host"`
	IP     string `json:"ip"`
	Result string `json:"result"`
	Open   bool   `json:"open"`
}

func axfrSection(st *state) *report.Section {
	s := report.New("axfr", "Trasferimento di zona")
	rows := []axfrRow{}
	open, tried := 0, 0
	for _, p := range st.probes {
		if p.AXFR == "" {
			continue
		}
		tried++
		rows = append(rows, axfrRow{p.Host, p.IP, p.AXFR, p.AXFROpen})
		if p.AXFROpen {
			open++
			s.Add(report.StatusFail, "Trasferimento di zona aperto su %s (%s): %s", p.Host, p.IP, p.AXFR)
		}
	}
	s.Details = rows
	switch {
	case tried == 0:
		s.Add(report.StatusInfo, "AXFR non verificato (nessun server raggiungibile)")
	case open == 0:
		s.Add(report.StatusOK, "AXFR rifiutato da tutti i %d indirizzi", tried)
	}
	return s
}
