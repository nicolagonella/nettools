package mailcheck

import (
	"context"
	"net/netip"

	"strumentiweb/internal/dnsbl"
	"strumentiweb/internal/netguard"
)

// checkBlacklist checks the unique public addresses of the MX hosts (at most
// dnsbl.MaxIPs, in preference order) against the DNSBL IP lists.
func (c *Checker) checkBlacklist(ctx context.Context, hosts []MXHost) *Section {
	var ips []netip.Addr
	seen := map[netip.Addr]bool{}
	skipped := 0
	for _, h := range hosts {
		for _, a := range h.Addrs {
			ip, err := netip.ParseAddr(a.IP)
			if err != nil || seen[ip] || !netguard.IsPublic(ip) {
				continue
			}
			seen[ip] = true
			if len(ips) == dnsbl.MaxIPs {
				skipped++
				continue
			}
			ips = append(ips, ip)
		}
	}
	if len(ips) == 0 {
		s := newSection("blacklist", "Blacklist")
		s.Add(StatusInfo, "Nessun indirizzo pubblico degli MX da controllare")
		return s
	}
	bl := &dnsbl.Checker{DNS: c.DNS}
	s := dnsbl.BuildSection("blacklist", "Blacklist", bl.CheckIPs(ctx, ips))
	if skipped > 0 {
		s.Add(StatusInfo, "Controllati solo i primi %d indirizzi degli MX (%d esclusi)", dnsbl.MaxIPs, skipped)
	}
	return s
}
