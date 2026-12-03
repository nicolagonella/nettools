package zonecheck

import (
	"context"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/report"
)

type dsInfo struct {
	KeyTag     uint16 `json:"key_tag"`
	Algorithm  string `json:"algorithm"`
	DigestType string `json:"digest_type"`
	Match      bool   `json:"match"`
}

type keyInfo struct {
	KeyTag    uint16 `json:"key_tag"`
	Flags     uint16 `json:"flags"`
	Role      string `json:"role"`
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits,omitempty"`
}

type sigInfo struct {
	Covered    string    `json:"covered"`
	KeyTag     uint16    `json:"key_tag"`
	Algorithm  string    `json:"algorithm"`
	Inception  time.Time `json:"inception"`
	Expiration time.Time `json:"expiration"`
	Valid      bool      `json:"valid"`
	Error      string    `json:"error,omitempty"`
}

type dnssecDetails struct {
	Server string    `json:"server,omitempty"`
	DS     []dsInfo  `json:"ds"`
	Keys   []keyInfo `json:"keys"`
	Sigs   []sigInfo `json:"sigs"`
	Denial string    `json:"denial,omitempty"`
}

// parseDS rebuilds DS records from their presentation form.
func parseDS(res *dnsq.Result) []*dns.DS {
	var out []*dns.DS
	for _, r := range res.Answer {
		if r.Type != "DS" {
			continue
		}
		rr, err := dns.NewRR(fmt.Sprintf("%s %d IN DS %s", dns.Fqdn(r.Name), r.TTL, r.Data))
		if ds, ok := rr.(*dns.DS); err == nil && ok {
			out = append(out, ds)
		}
	}
	return out
}

func algName(a uint8) string {
	if s, ok := dns.AlgorithmToString[a]; ok {
		return fmt.Sprintf("%s (%d)", s, a)
	}
	return fmt.Sprintf("%d", a)
}

func digestName(h uint8) string {
	if s, ok := dns.HashToString[h]; ok {
		return fmt.Sprintf("%s (%d)", s, h)
	}
	return fmt.Sprintf("%d", h)
}

// rsaBits returns the modulus size of an RSA DNSKEY (RFC 3110), 0 if not RSA.
func rsaBits(k *dns.DNSKEY) int {
	switch k.Algorithm {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512, dns.RSAMD5:
	default:
		return 0
	}
	b, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(b) < 3 {
		return 0
	}
	expLen, off := int(b[0]), 1
	if expLen == 0 {
		expLen, off = int(b[1])<<8|int(b[2]), 3
	}
	if off+expLen >= len(b) {
		return 0
	}
	return new(big.Int).SetBytes(b[off+expLen:]).BitLen()
}

func algStatus(a uint8) (report.Status, string) {
	switch a {
	case dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519, dns.ED448, dns.RSASHA256, dns.RSASHA512:
		return report.StatusOK, ""
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1:
		return report.StatusWarn, "basato su SHA-1, deprecato (RFC 8624): migrare a ECDSAP256SHA256 (13)"
	case dns.RSAMD5, dns.DSA, dns.DSANSEC3SHA1, dns.ECCGOST:
		return report.StatusFail, "non più sicuro o non supportato dai resolver"
	}
	return report.StatusWarn, "algoritmo sconosciuto"
}

func splitSigs(rrs []dns.RR, name string, t uint16) ([]dns.RR, []*dns.RRSIG) {
	var set []dns.RR
	var sigs []*dns.RRSIG
	for _, rr := range rrs {
		if !strings.EqualFold(rr.Header().Name, name) {
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == t {
			sigs = append(sigs, sig)
		} else if rr.Header().Rrtype == t {
			set = append(set, rr)
		}
	}
	return set, sigs
}

// verifySigs checks every signature over rrset; it returns the info rows and
// the key tags of the keys that produced a currently valid signature.
func verifySigs(rrset []dns.RR, sigs []*dns.RRSIG, keys []*dns.DNSKEY, now time.Time) ([]sigInfo, []uint16) {
	var rows []sigInfo
	var good []uint16
	for _, sig := range sigs {
		row := sigInfo{
			Covered: dns.TypeToString[sig.TypeCovered], KeyTag: sig.KeyTag, Algorithm: algName(sig.Algorithm),
			Inception: time.Unix(int64(sig.Inception), 0).UTC(), Expiration: time.Unix(int64(sig.Expiration), 0).UTC(),
		}
		var key *dns.DNSKEY
		for _, k := range keys {
			if k.KeyTag() == sig.KeyTag && k.Algorithm == sig.Algorithm {
				key = k
				break
			}
		}
		switch {
		case key == nil:
			row.Error = "chiave non presente nel DNSKEY"
		case sig.Verify(key, rrset) != nil:
			row.Error = "firma non valida: " + sig.Verify(key, rrset).Error()
		case !sig.ValidityPeriod(now):
			row.Error = "fuori dal periodo di validità"
		default:
			row.Valid = true
			good = append(good, sig.KeyTag)
		}
		rows = append(rows, row)
	}
	return rows, good
}

func (c *Checker) dnssecSection(ctx context.Context, st *state) *report.Section {
	s := report.New("dnssec", "DNSSEC")
	now := c.Now()
	det := &dnssecDetails{DS: []dsInfo{}, Keys: []keyInfo{}, Sigs: []sigInfo{}}

	var server *Probe
	for _, p := range st.probes {
		if p.ok {
			server = p
			break
		}
	}
	var keys []*dns.DNSKEY
	var keySet, soaSet []dns.RR
	var keySigs, soaSigs []*dns.RRSIG
	var nxResp *dns.Msg
	if server != nil {
		det.Server = server.Host + " (" + server.IP + ")"
		addr := netip.AddrPortFrom(netip.MustParseAddr(server.IP), 53).String()
		if r, _, err := c.Exchange(ctx, addr, newQuery(st.zone, dns.TypeDNSKEY, true, false)); err == nil {
			keySet, keySigs = splitSigs(r.Answer, st.zone, dns.TypeDNSKEY)
			for _, rr := range keySet {
				keys = append(keys, rr.(*dns.DNSKEY))
			}
		} else {
			s.Add(report.StatusWarn, "Query DNSKEY a %s fallita: %v", det.Server, err)
		}
		if r, _, err := c.Exchange(ctx, addr, newQuery(st.zone, dns.TypeSOA, true, false)); err == nil {
			soaSet, soaSigs = splitSigs(r.Answer, st.zone, dns.TypeSOA)
		}
		if len(keys) > 0 {
			if r, _, err := c.Exchange(ctx, addr, newQuery("_nx-zonecheck."+st.zone, dns.TypeA, true, false)); err == nil {
				nxResp = r
			}
		}
	}

	if len(st.ds) == 0 && len(keys) == 0 {
		if server == nil {
			s.Add(report.StatusInfo, "Nessun DS nella zona padre; DNSKEY non verificabili (nessun server autoritativo raggiungibile)")
		} else {
			s.Add(report.StatusInfo, "DNSSEC non attivo: nessun DS nella zona padre e nessuna DNSKEY")
		}
		s.Details = det
		return s
	}

	// DS records at the parent.
	matched := []uint16{}
	for _, ds := range st.ds {
		row := dsInfo{KeyTag: ds.KeyTag, Algorithm: algName(ds.Algorithm), DigestType: digestName(ds.DigestType)}
		for _, k := range keys {
			if k.KeyTag() != ds.KeyTag || k.Algorithm != ds.Algorithm {
				continue
			}
			if d := k.ToDS(ds.DigestType); d != nil && strings.EqualFold(d.Digest, ds.Digest) {
				row.Match = true
				matched = append(matched, ds.KeyTag)
			}
		}
		det.DS = append(det.DS, row)
		if ds.DigestType == dns.SHA1 {
			s.Add(report.StatusWarn, "DS %d usa il digest SHA-1 (tipo 1): pubblicare un DS SHA-256 (tipo 2)", ds.KeyTag)
		}
	}
	switch {
	case len(st.ds) == 0:
		s.Add(report.StatusWarn, "Zona firmata ma catena non completa: nessun record DS nella zona padre")
	case len(keys) == 0:
		s.Add(report.StatusFail, "DS presente nella zona padre ma nessuna DNSKEY nella zona: la risoluzione fallisce (bogus)")
	case len(matched) == 0:
		s.Add(report.StatusFail, "Nessun DS corrisponde a una DNSKEY della zona: catena di fiducia interrotta")
	default:
		s.Add(report.StatusOK, "DS nella zona padre corrispondente alla chiave %d", matched[0])
		for _, d := range det.DS {
			if !d.Match {
				s.Add(report.StatusInfo, "DS %d non corrisponde ad alcuna DNSKEY (residuo di un rollover?)", d.KeyTag)
			}
		}
	}

	// Keys.
	algSeen := map[uint8]bool{}
	for _, k := range keys {
		row := keyInfo{KeyTag: k.KeyTag(), Flags: k.Flags, Algorithm: algName(k.Algorithm), Bits: rsaBits(k), Role: "ZSK"}
		if k.Flags&dns.SEP != 0 {
			row.Role = "KSK"
		}
		if k.Flags&dns.REVOKE != 0 {
			row.Role += " (revocata)"
		}
		det.Keys = append(det.Keys, row)
		if !algSeen[k.Algorithm] {
			algSeen[k.Algorithm] = true
			if as, msg := algStatus(k.Algorithm); as != report.StatusOK {
				s.Add(as, "Algoritmo %s: %s", algName(k.Algorithm), msg)
			} else {
				s.Add(report.StatusOK, "Algoritmo %s", algName(k.Algorithm))
			}
		}
		if row.Bits > 0 && row.Bits < 2048 {
			s.Add(report.StatusWarn, "Chiave %s %d RSA da %d bit: almeno 2048 raccomandati", row.Role, row.KeyTag, row.Bits)
		}
	}

	// Signatures. Without a DS resolvers ignore them, so problems are
	// only warnings.
	sigFail := report.StatusFail
	if len(st.ds) == 0 {
		sigFail = report.StatusWarn
	}
	if len(keys) > 0 {
		rows, good := verifySigs(keySet, keySigs, keys, now)
		det.Sigs = append(det.Sigs, rows...)
		switch {
		case len(keySigs) == 0:
			s.Add(sigFail, "DNSKEY senza firme RRSIG")
		case len(good) == 0:
			s.Add(sigFail, "Nessuna firma valida sul DNSKEY")
		case len(matched) > 0 && !slices.ContainsFunc(good, func(t uint16) bool { return slices.Contains(matched, t) }):
			s.Add(sigFail, "Il DNSKEY non è firmato dalla chiave indicata dal DS")
		default:
			s.Add(report.StatusOK, "Firma del DNSKEY verificata")
		}
		rows, good = verifySigs(soaSet, soaSigs, keys, now)
		det.Sigs = append(det.Sigs, rows...)
		switch {
		case len(soaSigs) == 0:
			s.Add(sigFail, "SOA senza firme RRSIG")
		case len(good) == 0:
			s.Add(sigFail, "Nessuna firma valida sul SOA")
		default:
			s.Add(report.StatusOK, "Firma del SOA verificata")
		}
		for _, r := range det.Sigs {
			if !r.Valid {
				continue
			}
			// Online signers (e.g. Cloudflare) use signatures valid for a
			// couple of days: only warn when little of the lifetime is left.
			left, life := r.Expiration.Sub(now), r.Expiration.Sub(r.Inception)
			if left < 7*24*time.Hour && left < life/4 {
				s.Add(report.StatusWarn, "La firma RRSIG %s (chiave %d) scade tra %s", r.Covered, r.KeyTag, human(left))
			}
		}
		denial(s, det, nxResp)
	}

	// What the recursive resolver thinks.
	switch {
	case st.resolverError != "":
		s.Add(report.StatusFail, "Il resolver non risolve la zona (%s): possibile errore DNSSEC", st.resolverError)
	case st.resolverSOA != nil && st.resolverSOA.AD:
		s.Add(report.StatusOK, "Il resolver ha validato la zona (flag AD)")
	case len(st.ds) > 0:
		s.Add(report.StatusInfo, "Il resolver non ha impostato il flag AD")
	}
	s.Details = det
	return s
}

// denial reports NSEC vs NSEC3 from a negative answer.
func denial(s *report.Section, det *dnssecDetails, r *dns.Msg) {
	if r == nil {
		return
	}
	for _, rr := range r.Ns {
		switch v := rr.(type) {
		case *dns.NSEC3:
			det.Denial = fmt.Sprintf("NSEC3 (iterazioni %d, salt %s, opt-out %v)", v.Iterations, v.Salt, v.Flags&1 == 1)
			if v.Iterations > 0 {
				s.Add(report.StatusInfo, "NSEC3 con %d iterazioni: RFC 9276 raccomanda 0", v.Iterations)
			}
			if v.Salt != "" && v.Salt != "-" {
				s.Add(report.StatusInfo, "NSEC3 con salt: RFC 9276 raccomanda di non usarlo")
			}
			return
		case *dns.NSEC:
			det.Denial = "NSEC"
			s.Add(report.StatusInfo, "Negazione di esistenza con NSEC: i nomi della zona sono enumerabili (zone walking)")
			return
		}
	}
}
