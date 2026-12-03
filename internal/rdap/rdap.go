// Package rdap queries registration data (domains, IP networks, ASNs) over
// RDAP (RFC 9082/9083), locating the authoritative server through the IANA
// bootstrap registries (RFC 9224), and normalizes the answer.
package rdap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"strumentiweb/internal/dnsq"
)

const (
	DefaultBootstrap = "https://data.iana.org/rdap/"
	maxBody          = 4 << 20
)

// Error is a user-facing error with the HTTP status the API should use.
type Error struct {
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

func errf(status int, format string, a ...any) error {
	return &Error{Status: status, Msg: fmt.Sprintf(format, a...)}
}

// Client performs RDAP lookups. HTTP must be the netguard-protected client
// in production; tests inject a plain one and a local bootstrap URL.
type Client struct {
	HTTP      *http.Client
	Bootstrap string        // base URL of the bootstrap files (with trailing slash)
	TTL       time.Duration // bootstrap cache lifetime
	Now       func() time.Time

	// Port-43 whois fallback for TLDs without RDAP (e.g. .it); disabled if
	// Dial is nil. WhoisServers, WhoisPort and IANAWhois are test overrides.
	Dial         DialFunc
	WhoisServers map[string]string
	WhoisPort    string
	IANAWhois    string

	mu         sync.Mutex
	cache      map[string]*bootstrap
	whoisCache map[string]string
}

func New(hc *http.Client) *Client {
	return &Client{HTTP: hc, Bootstrap: DefaultBootstrap, TTL: 24 * time.Hour, Now: time.Now}
}

type bootstrap struct {
	fetched  time.Time
	Services [][][]string `json:"services"`
}

// services returns the bootstrap registry ("dns", "ipv4", "ipv6", "asn"),
// cached for TTL; a stale copy is used if the refresh fails.
func (c *Client) services(ctx context.Context, kind string) ([][][]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cache == nil {
		c.cache = map[string]*bootstrap{}
	}
	b := c.cache[kind]
	if b != nil && c.Now().Sub(b.fetched) < c.TTL {
		return b.Services, nil
	}
	var nb bootstrap
	_, err := c.getJSON(ctx, c.Bootstrap+kind+".json", &nb)
	if err != nil {
		if b != nil {
			return b.Services, nil
		}
		return nil, errf(http.StatusBadGateway, "bootstrap IANA (%s) non disponibile: %v", kind, err)
	}
	nb.fetched = c.Now()
	c.cache[kind] = &nb
	return nb.Services, nil
}

func (c *Client) getJSON(ctx context.Context, url string, v any) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return nil, fmt.Errorf("JSON non valido: %w", err)
	}
	return body, nil
}

var errNotFound = errors.New("non trovato")

// pickURL prefers an https base URL and makes sure it ends with a slash.
func pickURL(urls []string) string {
	best := ""
	for _, u := range urls {
		if strings.HasPrefix(u, "https://") {
			best = u
			break
		}
		if best == "" {
			best = u
		}
	}
	if best != "" && !strings.HasSuffix(best, "/") {
		best += "/"
	}
	return best
}

// Lookup resolves q (domain, IP address or prefix, "AS123"/"123") to its
// RDAP record.
func (c *Client) Lookup(ctx context.Context, q string) (*Result, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil, errf(http.StatusBadRequest, "inserisci un dominio, un IP o un ASN")
	}
	if n, ok := parseASN(q); ok {
		return c.lookupASN(ctx, n)
	}
	if p, err := netip.ParsePrefix(q); err == nil {
		return c.lookupIP(ctx, p.Addr(), p.Masked().String())
	}
	if a, err := netip.ParseAddr(q); err == nil {
		return c.lookupIP(ctx, a.Unmap(), a.Unmap().String())
	}
	return c.lookupDomain(ctx, q)
}

func parseASN(q string) (uint32, bool) {
	s := strings.ToUpper(q)
	s = strings.TrimPrefix(s, "AS")
	if s == "" || strings.ContainsAny(s, ".:") {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(n), true
}

func (c *Client) lookupDomain(ctx context.Context, q string) (*Result, error) {
	name, err := dnsq.NormalizeName(q)
	if err != nil || !strings.Contains(name, ".") {
		return nil, errf(http.StatusBadRequest, "dominio non valido: %s", q)
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(name)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "%s non è un dominio registrabile", name)
	}
	svcs, err := c.services(ctx, "dns")
	if err != nil {
		return nil, err
	}
	// Longest matching suffix among the bootstrap entries.
	base, match := "", ""
	for _, s := range svcs {
		if len(s) < 2 {
			continue
		}
		for _, e := range s[0] {
			e = strings.ToLower(strings.TrimSuffix(e, "."))
			if (reg == e || strings.HasSuffix(reg, "."+e)) && len(e) > len(match) {
				base, match = pickURL(s[1]), e
			}
		}
	}
	if base == "" {
		tld := reg[strings.LastIndexByte(reg, '.')+1:]
		if c.Dial != nil {
			return c.lookupWhois(ctx, reg, tld)
		}
		return nil, errf(http.StatusNotFound, "il registro .%s non offre RDAP (nessun servizio nel bootstrap IANA): consulta il whois del registro", tld)
	}
	return c.fetch(ctx, "domain", reg, base+"domain/"+reg)
}

func (c *Client) lookupIP(ctx context.Context, a netip.Addr, path string) (*Result, error) {
	kind := "ipv4"
	if a.Is6() {
		kind = "ipv6"
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return nil, errf(http.StatusBadRequest, "%s è un indirizzo privato o riservato: non ha dati di registrazione", a)
	}
	svcs, err := c.services(ctx, kind)
	if err != nil {
		return nil, err
	}
	base, bits := "", -1
	for _, s := range svcs {
		if len(s) < 2 {
			continue
		}
		for _, e := range s[0] {
			p, err := netip.ParsePrefix(e)
			if err == nil && p.Contains(a) && p.Bits() > bits {
				base, bits = pickURL(s[1]), p.Bits()
			}
		}
	}
	if base == "" {
		return nil, errf(http.StatusNotFound, "nessun registro RDAP per %s", a)
	}
	return c.fetch(ctx, "ip", path, base+"ip/"+path)
}

func (c *Client) lookupASN(ctx context.Context, n uint32) (*Result, error) {
	svcs, err := c.services(ctx, "asn")
	if err != nil {
		return nil, err
	}
	base := ""
	for _, s := range svcs {
		if len(s) < 2 {
			continue
		}
		for _, e := range s[0] {
			lo, hi, found := strings.Cut(e, "-")
			if !found {
				hi = lo
			}
			l, err1 := strconv.ParseUint(lo, 10, 32)
			h, err2 := strconv.ParseUint(hi, 10, 32)
			if err1 == nil && err2 == nil && uint64(n) >= l && uint64(n) <= h {
				base = pickURL(s[1])
			}
		}
	}
	if base == "" {
		return nil, errf(http.StatusNotFound, "nessun registro RDAP per AS%d", n)
	}
	q := strconv.FormatUint(uint64(n), 10)
	return c.fetch(ctx, "asn", "AS"+q, base+"autnum/"+q)
}

func (c *Client) fetch(ctx context.Context, kind, query, url string) (*Result, error) {
	var obj object
	body, err := c.getJSON(ctx, url, &obj)
	if errors.Is(err, errNotFound) {
		return nil, errf(http.StatusNotFound, "%s non trovato nel registro (%s)", query, url)
	}
	if err != nil {
		return nil, errf(http.StatusBadGateway, "errore RDAP da %s: %v", url, err)
	}
	r := normalize(kind, &obj, c.Now())
	r.Query, r.Source = query, url
	var pretty bytes.Buffer
	if json.Indent(&pretty, body, "", "  ") == nil {
		r.Raw = pretty.String()
	}
	return r, nil
}
