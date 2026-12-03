package mailheaders

import (
	"net/mail"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"strumentiweb/internal/netguard"
)

// Hop is one Received header, in chronological order (the first hop is the
// bottom-most header).
type Hop struct {
	N         int        `json:"n"`
	From      string     `json:"from,omitempty"` // HELO name or first token after "from"
	RDNS      string     `json:"rdns,omitempty"` // reverse name added by the receiver
	IP        string     `json:"ip,omitempty"`   // connecting IP
	Private   bool       `json:"private"`        // IP is private/reserved
	By        string     `json:"by,omitempty"`   // receiving host
	With      string     `json:"with,omitempty"` // protocol (ESMTPS, SMTP, ...)
	TLS       string     `json:"tls,omitempty"`  // TLS version if stated
	Cipher    string     `json:"cipher,omitempty"`
	Encrypted bool       `json:"encrypted"` // TLS stated or protocol with "S"
	Time      *time.Time `json:"time,omitempty"`
	DelaySec  *int64     `json:"delay_s,omitempty"` // vs the previous hop with a date
	Raw       string     `json:"raw"`
}

var (
	fromPartRe = regexp.MustCompile(`(?is)^\s*from\s+(.*?)(?:\s+by\s+|$)`)
	byRe       = regexp.MustCompile(`(?i)(?:^|\s)by\s+([^\s;()]+)`)
	withRe     = regexp.MustCompile(`(?i)(?:^|\s)with\s+([^\s;()]+)`)
	bracketIP  = regexp.MustCompile(`\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]`)
	heloRe     = regexp.MustCompile(`(?i)helo[= ]+([^\s)\]]+)`)
	rdnsRe     = regexp.MustCompile(`\(\s*([A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9])\.?\s*\[`)
	tlsRe      = regexp.MustCompile(`(?i)\b(?:TLS\s?v?|version=TLS)(1)[._]([0-3])\b`)
	cipherRe   = regexp.MustCompile(`(?i)\bcipher[= ]+([A-Z0-9_-]{6,})`)
	exiTLSRe   = regexp.MustCompile(`(?i)\btls\s+(TLS_[A-Z0-9_]+)`)
	ipTokenRe  = regexp.MustCompile(`[0-9A-Fa-f:.]{7,}`)
)

func parseReceived(v string) Hop {
	h := Hop{Raw: v}
	clauses := v
	if i := strings.LastIndexByte(v, ';'); i >= 0 {
		clauses = v[:i]
		if t, ok := parseDate(v[i+1:]); ok {
			h.Time = &t
		}
	}

	rest := clauses
	if m := fromPartRe.FindStringSubmatchIndex(clauses); m != nil {
		from := clauses[m[2]:m[3]]
		rest = clauses[m[3]:] // starts with " by ..." when present
		if f := strings.Fields(from); len(f) > 0 {
			h.From = strings.Trim(f[0], "[]")
		}
		if hm := heloRe.FindStringSubmatch(from); hm != nil && (h.From == "" || isIP(h.From)) {
			h.From = hm[1]
		}
		if rm := rdnsRe.FindStringSubmatch(from); rm != nil && !isIP(rm[1]) {
			h.RDNS = rm[1]
		}
		h.IP = findIP(from)
	}
	if m := byRe.FindStringSubmatch(rest); m != nil {
		h.By = m[1]
	}
	if m := withRe.FindStringSubmatch(rest); m != nil {
		h.With = m[1]
	}
	if m := tlsRe.FindStringSubmatch(v); m != nil {
		h.TLS = "TLS " + m[1] + "." + m[2]
	}
	if m := cipherRe.FindStringSubmatch(v); m != nil {
		h.Cipher = m[1]
	} else if m := exiTLSRe.FindStringSubmatch(v); m != nil {
		h.Cipher = m[1]
	}
	w := strings.ToUpper(h.With)
	h.Encrypted = h.TLS != "" || h.Cipher != "" ||
		strings.HasSuffix(w, "SMTPS") || strings.HasSuffix(w, "SMTPSA") || w == "LMTPS" || w == "HTTPS"
	if h.IP != "" {
		a, _ := netip.ParseAddr(h.IP)
		h.Private = !netguard.IsPublic(a)
	}
	return h
}

func isIP(s string) bool {
	_, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return err == nil
}

// findIP returns the connecting IP of a "from" clause. The first token is
// the HELO name (possibly a bracketed literal, which the client chooses), so
// an address in the following comment, added by the receiver, wins:
// "from helo (rdns [ip])". Then any bracketed or bare IP, HELO included.
func findIP(from string) string {
	helo, rest, _ := strings.Cut(strings.TrimSpace(from), " ")
	for _, part := range []string{rest, helo} {
		for _, m := range bracketIP.FindAllStringSubmatch(part, -1) {
			if a, err := netip.ParseAddr(m[1]); err == nil {
				return a.Unmap().String()
			}
		}
		for _, tok := range ipTokenRe.FindAllString(part, -1) {
			tok = strings.Trim(tok, ".:")
			if a, err := netip.ParseAddr(tok); err == nil {
				return a.Unmap().String()
			}
		}
	}
	return ""
}

var dateLayouts = []string{
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 MST",
	"2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04 -0700",
	"Mon Jan 2 15:04:05 2006 -0700",
	"Mon, 2 Jan 06 15:04:05 -0700",
	time.RFC3339,
}

var commentRe = regexp.MustCompile(`\([^()]*\)`)

// parseDate is tolerant: net/mail first, then common variants without the
// trailing comment or with odd whitespace.
func parseDate(s string) (time.Time, bool) {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return time.Time{}, false
	}
	if t, err := mail.ParseDate(s); err == nil {
		return t, true
	}
	s = strings.TrimSpace(commentRe.ReplaceAllString(s, ""))
	if t, err := mail.ParseDate(s); err == nil {
		return t, true
	}
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// buildHops parses the Received headers (newest first in the message) and
// returns them in chronological order with the delay between hops.
func buildHops(values []string) []Hop {
	const maxHops = 100
	if len(values) > maxHops {
		values = values[:maxHops]
	}
	hops := make([]Hop, 0, len(values))
	for i := len(values) - 1; i >= 0; i-- {
		h := parseReceived(values[i])
		h.N = len(hops) + 1
		hops = append(hops, h)
	}
	var prev *time.Time
	for i := range hops {
		if hops[i].Time == nil {
			continue
		}
		if prev != nil {
			d := int64(hops[i].Time.Sub(*prev) / time.Second)
			hops[i].DelaySec = &d
		}
		prev = hops[i].Time
	}
	return hops
}
