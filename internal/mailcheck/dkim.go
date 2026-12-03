package mailcheck

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"slices"
	"strings"
	"sync"
	"unicode"

	"github.com/miekg/dns"
)

// CommonSelectors are tried when the user does not know the selector.
// The real one is the s= tag of a DKIM-Signature header.
var CommonSelectors = []string{
	"default", "dkim", "mail", "selector1", "selector2", "google",
	"k1", "k2", "k3", "s1", "s2", "key1", "key2", "sig1", "smtp", "mx",
	"zoho", "mandrill", "mxvault", "everlytickey1", "everlytickey2",
	"protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3",
	"mailjet", "hs1", "hs2", "resend", "dkim1", "dkim2",
}

type DKIMKey struct {
	Selector string `json:"selector"`
	Record   string `json:"record"`
	KeyType  string `json:"key_type"`
	Bits     int    `json:"bits,omitempty"`
	Revoked  bool   `json:"revoked,omitempty"`
	Testing  bool   `json:"testing,omitempty"`
	Error    string `json:"error,omitempty"`
}

func (c *Checker) checkDKIM(ctx context.Context, domain string, user []string) *Section {
	s := newSection("dkim", "DKIM")
	sels := dedupe(append(slices.Clone(user), CommonSelectors...))

	keys := make([]*DKIMKey, len(sels))
	errs := make([]error, len(sels))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, sel := range sels {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			keys[i], errs[i] = c.lookupDKIM(ctx, sel, domain)
		})
	}
	wg.Wait()

	var found []*DKIMKey
	for i, k := range keys {
		if errs[i] != nil && slices.Contains(user, sels[i]) {
			s.Add(StatusWarn, "Selettore %s: %v", sels[i], errs[i])
		}
		if k != nil {
			found = append(found, k)
		}
	}
	if len(found) == 0 {
		if len(user) > 0 {
			s.Add(StatusFail, "Nessuna chiave DKIM per i selettori indicati (%s)", strings.Join(user, ", "))
		} else {
			s.Add(StatusWarn, "Nessuna chiave trovata tra i selettori comuni. Il DKIM può comunque esistere con un altro selettore: cercalo nel tag s= dell'header DKIM-Signature di un messaggio inviato")
		}
		return s
	}

	for _, k := range found {
		s.Records = append(s.Records, k.Selector+"._domainkey: "+k.Record)
		switch {
		case k.Error != "":
			s.Add(StatusFail, "%s: %s", k.Selector, k.Error)
		case k.Revoked:
			s.Add(StatusInfo, "%s: chiave revocata (p= vuoto)", k.Selector)
		case k.KeyType == "ed25519":
			s.Add(StatusOK, "%s: Ed25519", k.Selector)
		case k.Bits < 1024:
			s.Add(StatusFail, "%s: RSA %d bit, troppo debole (molti destinatari la ignorano)", k.Selector, k.Bits)
		case k.Bits < 2048:
			s.Add(StatusWarn, "%s: RSA %d bit, consigliati 2048", k.Selector, k.Bits)
		default:
			s.Add(StatusOK, "%s: RSA %d bit", k.Selector, k.Bits)
		}
		if k.Testing {
			s.Add(StatusWarn, "%s: flag t=y, la chiave è in modalità test", k.Selector)
		}
	}
	s.Details = found
	return s
}

func (c *Checker) lookupDKIM(ctx context.Context, sel, domain string) (*DKIMKey, error) {
	res, err := c.DNS.Query(ctx, sel+"._domainkey."+domain, dns.TypeTXT)
	if err != nil {
		return nil, err
	}
	for _, v := range res.Values("TXT") {
		t := parseTags(v)
		p, ok := t.get("p")
		if !ok {
			continue
		}
		if ver, ok := t.get("v"); ok && ver != "DKIM1" {
			continue
		}
		return parseDKIMKey(sel, v, t, p), nil
	}
	return nil, nil
}

func parseDKIMKey(sel, rec string, t tagList, p string) *DKIMKey {
	k := &DKIMKey{Selector: sel, Record: rec, KeyType: "rsa"}
	if kt, ok := t.get("k"); ok {
		k.KeyType = strings.ToLower(kt)
	}
	if fl, ok := t.get("t"); ok && slices.Contains(strings.Split(fl, ":"), "y") {
		k.Testing = true
	}
	p = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, p)
	if p == "" {
		k.Revoked = true
		return k
	}
	der, err := base64.StdEncoding.DecodeString(p)
	if err != nil {
		if der, err = base64.RawStdEncoding.DecodeString(p); err != nil {
			k.Error = "la chiave pubblica non è base64 valido"
			return k
		}
	}
	switch k.KeyType {
	case "rsa":
		pub, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			if rk, err2 := x509.ParsePKCS1PublicKey(der); err2 == nil {
				pub, err = rk, nil
			}
		}
		rk, ok := pub.(*rsa.PublicKey)
		if err != nil || !ok {
			k.Error = "chiave RSA non leggibile"
			return k
		}
		k.Bits = rk.N.BitLen()
	case "ed25519":
		if len(der) != 32 {
			k.Error = "chiave Ed25519 di lunghezza errata"
			return k
		}
		k.Bits = 256
	default:
		k.Error = "tipo di chiave sconosciuto: " + k.KeyType
	}
	return k
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := in[:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
