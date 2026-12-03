// Package mailcheck builds the e-mail health report of a domain:
// MX, SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI, DNSBL listing of the MX
// addresses and an SMTP/STARTTLS probe.
//
// Every check produces a Section with findings whose status is
// info < ok < warn < fail; the section status is the worst finding.
// User-facing messages are in Italian.
package mailcheck

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/report"
)

type (
	Status  = report.Status
	Finding = report.Finding
	Section = report.Section
)

const (
	StatusInfo = report.StatusInfo
	StatusOK   = report.StatusOK
	StatusWarn = report.StatusWarn
	StatusFail = report.StatusFail
)

var newSection = report.New

type Report struct {
	Domain     string     `json:"domain"`
	DNSSEC     bool       `json:"dnssec"`
	Sections   []*Section `json:"sections"`
	DurationMs int64      `json:"duration_ms"`
}

type Options struct {
	Selectors []string // extra DKIM selectors, checked before the common ones
	SMTP      bool     // run the SMTP/STARTTLS probe against the MX hosts
}

// Checker holds the network dependencies. HTTP and Dial must be the
// netguard-protected ones in production.
type Checker struct {
	DNS      dnsq.Resolver
	HTTP     *http.Client
	Dial     func(ctx context.Context, network, addr string) (net.Conn, error)
	EHLOName string
}

func (c *Checker) Check(ctx context.Context, domain string, opt Options) *Report {
	start := time.Now()
	r := &Report{Domain: domain}

	var (
		mx, spf, dm, dkim, tlsrpt *Section
		hosts                     []MXHost
		dmarc                     *DMARCInfo
		wg                        sync.WaitGroup
	)
	wg.Go(func() { mx, hosts, r.DNSSEC = c.checkMX(ctx, domain) })
	wg.Go(func() { spf = c.checkSPF(ctx, domain) })
	wg.Go(func() { dm, dmarc = c.checkDMARC(ctx, domain) })
	wg.Go(func() { dkim = c.checkDKIM(ctx, domain, opt.Selectors) })
	wg.Go(func() { tlsrpt = c.checkTLSRPT(ctx, domain) })
	wg.Wait()

	// Second phase: checks that depend on MX or DMARC results.
	var mtasts, bimi, smtp, bl *Section
	wg.Go(func() { mtasts = c.checkMTASTS(ctx, domain, hosts) })
	wg.Go(func() { bimi = c.checkBIMI(ctx, domain, dmarc) })
	if len(hosts) > 0 {
		wg.Go(func() { bl = c.checkBlacklist(ctx, hosts) })
	}
	if opt.SMTP && len(hosts) > 0 {
		wg.Go(func() { smtp = c.checkSMTP(ctx, hosts) })
	}
	wg.Wait()

	r.Sections = []*Section{mx, spf, dm, dkim, mtasts, tlsrpt, bimi}
	if bl != nil {
		r.Sections = append(r.Sections, bl)
	}
	if smtp != nil {
		r.Sections = append(r.Sections, smtp)
	}
	r.DurationMs = time.Since(start).Milliseconds()
	return r
}

// txtWithPrefix returns the TXT records at name that start with the given
// version tag (e.g. "v=spf1"), case-insensitively. NXDOMAIN is not an error.
func (c *Checker) txtWithPrefix(ctx context.Context, name, prefix string) ([]string, error) {
	res, err := c.DNS.Query(ctx, name, dnsTypeTXT)
	if err != nil {
		return nil, err
	}
	if res.Rcode != "NOERROR" && res.Rcode != "NXDOMAIN" {
		return nil, fmt.Errorf("risposta DNS %s per %s", res.Rcode, name)
	}
	var out []string
	for _, v := range res.Values("TXT") {
		if hasVersion(v, prefix) {
			out = append(out, v)
		}
	}
	return out, nil
}

func hasVersion(rec, prefix string) bool {
	if len(rec) < len(prefix) || !strings.EqualFold(rec[:len(prefix)], prefix) {
		return false
	}
	rest := rec[len(prefix):]
	return rest == "" || rest[0] == ';' || rest[0] == ' '
}

// tagList parses "k=v; k2=v2" records (DMARC, DKIM, MTA-STS, TLS-RPT, BIMI).
type tagList struct {
	keys []string
	vals map[string]string
}

func parseTags(s string) tagList {
	t := tagList{vals: map[string]string{}}
	for _, part := range strings.Split(s, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if _, dup := t.vals[k]; !dup {
			t.keys = append(t.keys, k)
		}
		t.vals[k] = strings.TrimSpace(v)
	}
	return t
}

func (t tagList) get(k string) (string, bool) {
	v, ok := t.vals[k]
	return v, ok
}

func (t tagList) first() string {
	if len(t.keys) == 0 {
		return ""
	}
	return t.keys[0]
}

func orgDomain(d string) string {
	d = strings.ToLower(strings.TrimSuffix(d, "."))
	if o, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return o
	}
	return d
}

func trimDot(s string) string { return strings.TrimSuffix(s, ".") }
