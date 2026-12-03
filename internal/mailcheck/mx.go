package mailcheck

import (
	"context"
	"fmt"
	"net/netip"
	"sort"

	"github.com/miekg/dns"

	"strumentiweb/internal/netguard"
)

const dnsTypeTXT = dns.TypeTXT

type IPInfo struct {
	IP     string `json:"ip"`
	PTR    string `json:"ptr,omitempty"`
	FCrDNS bool   `json:"fcrdns"`
	Error  string `json:"error,omitempty"`
}

type MXHost struct {
	Pref  uint16   `json:"pref"`
	Host  string   `json:"host"`
	Addrs []IPInfo `json:"addrs"`
}

// checkMX returns the section, the MX hosts with their addresses (nil for
// no MX / null MX) and whether the MX answer was DNSSEC-validated (AD).
func (c *Checker) checkMX(ctx context.Context, domain string) (*Section, []MXHost, bool) {
	s := newSection("mx", "MX")
	res, err := c.DNS.Query(ctx, domain, dns.TypeMX)
	if err != nil {
		s.Add(StatusFail, "Errore DNS: %v", err)
		return s, nil, false
	}
	switch res.Rcode {
	case "NOERROR":
	case "NXDOMAIN":
		s.Add(StatusFail, "Il dominio %s non esiste (NXDOMAIN)", domain)
		return s, nil, false
	default:
		s.Add(StatusFail, "Risposta DNS %s", res.Rcode)
		return s, nil, false
	}

	var hosts []MXHost
	for _, v := range res.Values("MX") {
		var h MXHost
		if _, err := fmt.Sscanf(v, "%d %s", &h.Pref, &h.Host); err != nil {
			continue
		}
		hosts = append(hosts, h)
		s.Records = append(s.Records, v)
	}
	sort.SliceStable(hosts, func(i, j int) bool { return hosts[i].Pref < hosts[j].Pref })
	s.Details = hosts

	if len(hosts) == 0 {
		s.Add(StatusWarn, "Nessun record MX: i mittenti proveranno a consegnare all'indirizzo A/AAAA del dominio")
		return s, nil, res.AD
	}
	if len(hosts) == 1 && hosts[0].Host == "." {
		s.Add(StatusInfo, "Null MX (RFC 7505): il dominio dichiara di non accettare posta")
		return s, nil, res.AD
	}

	before := len(s.Findings)
	for i := range hosts {
		c.resolveMX(ctx, s, &hosts[i])
	}
	if len(s.Findings) == before {
		s.Add(StatusOK, "%d server MX, tutti risolvono e hanno un PTR coerente", len(hosts))
	}
	return s, hosts, res.AD
}

func (c *Checker) resolveMX(ctx context.Context, s *Section, h *MXHost) {
	name := trimDot(h.Host)
	if _, err := netip.ParseAddr(name); err == nil {
		s.Add(StatusFail, "%s è un indirizzo IP: un MX deve essere un nome host", name)
		return
	}
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		res, err := c.DNS.Query(ctx, name, qt)
		if err != nil {
			s.Add(StatusWarn, "%s: %v", name, err)
			continue
		}
		if qt == dns.TypeA && res.Has("CNAME") {
			s.Add(StatusWarn, "%s è un alias CNAME: la RFC 5321 richiede che l'MX punti a un nome con record A/AAAA", name)
		}
		for _, ip := range res.Values(dns.TypeToString[qt]) {
			h.Addrs = append(h.Addrs, c.fcrdns(ctx, ip))
		}
	}
	if len(h.Addrs) == 0 {
		s.Add(StatusFail, "%s non risolve in alcun indirizzo", name)
		return
	}
	for _, a := range h.Addrs {
		ip, _ := netip.ParseAddr(a.IP)
		switch {
		case !netguard.IsPublic(ip):
			s.Add(StatusWarn, "%s punta a un indirizzo privato/riservato (%s)", name, a.IP)
		case a.Error != "":
			s.Add(StatusInfo, "%s (%s): PTR non verificabile (%s)", name, a.IP, a.Error)
		case a.PTR == "":
			s.Add(StatusWarn, "%s (%s) non ha un record PTR", name, a.IP)
		case !a.FCrDNS:
			s.Add(StatusWarn, "%s (%s): il PTR %s non risolve di nuovo nello stesso IP", name, a.IP, a.PTR)
		}
	}
}

// fcrdns does a forward-confirmed reverse DNS check of ip: it passes if any
// of the PTR names resolves back to ip. A lookup failure (timeout, SERVFAIL)
// is reported in Error, never as a missing PTR.
func (c *Checker) fcrdns(ctx context.Context, ip string) IPInfo {
	info := IPInfo{IP: ip}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	rev, _ := dns.ReverseAddr(ip)
	res, err := c.DNS.Query(ctx, rev, dns.TypePTR)
	if err == nil && res.Rcode != "NOERROR" && res.Rcode != "NXDOMAIN" {
		err = fmt.Errorf("risposta DNS %s", res.Rcode)
	}
	if err != nil {
		info.Error = err.Error()
		return info
	}
	ptrs := res.Values("PTR")
	if len(ptrs) == 0 {
		return info
	}
	info.PTR = ptrs[0]
	qt := dns.TypeA
	if addr.Is6() {
		qt = dns.TypeAAAA
	}
	for _, ptr := range ptrs {
		fwd, err := c.DNS.Query(ctx, ptr, qt)
		if err != nil {
			continue
		}
		for _, v := range fwd.Values(dns.TypeToString[qt]) {
			if a2, err := netip.ParseAddr(v); err == nil && a2 == addr {
				info.PTR, info.FCrDNS = ptr, true
				return info
			}
		}
	}
	return info
}
