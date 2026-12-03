package httpcheck

import (
	"crypto/tls"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"strumentiweb/internal/report"
)

func analyzeRedirects(s *report.Section, start *url.URL, hops []Hop) {
	n := 0
	for i, h := range hops {
		if h.Error != "" {
			s.Add(report.StatusFail, "Errore su %s: %s", h.URL, h.Error)
			continue
		}
		if h.Status >= 300 && h.Status <= 399 && h.Location != "" {
			n++
		}
		if i > 0 && strings.HasPrefix(hops[i-1].URL, "https:") && strings.HasPrefix(h.URL, "http:") {
			s.Add(report.StatusWarn, "Downgrade: redirect da HTTPS a HTTP (%s → %s)", hops[i-1].URL, h.URL)
		}
	}
	switch n {
	case 0:
		s.Add(report.StatusInfo, "Nessun redirect")
	case 1:
		s.Add(report.StatusInfo, "1 redirect")
	default:
		s.Add(report.StatusInfo, "%d redirect in catena", n)
	}

	if start.Scheme != "http" {
		return
	}
	for i := 1; i < len(hops); i++ {
		if strings.HasPrefix(hops[i].URL, "https:") {
			prev := hops[i-1]
			s.Add(report.StatusOK, "HTTP reindirizza a HTTPS (%d)", prev.Status)
			if prev.Status == http.StatusFound || prev.Status == http.StatusTemporaryRedirect || prev.Status == http.StatusSeeOther {
				s.Add(report.StatusInfo, "Il redirect verso HTTPS è temporaneo (%d): meglio 301 o 308", prev.Status)
			}
			if i > 1 {
				s.Add(report.StatusInfo, "Il passaggio a HTTPS avviene solo dopo %d redirect in HTTP", i-1)
			}
			return
		}
	}
	if last := hops[len(hops)-1]; last.Error == "" {
		s.Add(report.StatusWarn, "Nessun redirect da HTTP a HTTPS: il sito resta in chiaro")
	}
}

var maxAgeRe = regexp.MustCompile(`(?i)max-age\s*=\s*"?(\d+)`)

const sixMonths = 15552000

func securitySection(h http.Header, https bool) *report.Section {
	s := report.New("security", "Header di sicurezza")

	// HSTS (ignored by browsers over plain HTTP).
	if v := h.Get("Strict-Transport-Security"); !https {
		s.Add(report.StatusInfo, "HSTS non applicabile: la risposta finale è in HTTP")
	} else if v == "" {
		s.Add(report.StatusWarn, "Strict-Transport-Security assente")
	} else {
		lv := strings.ToLower(v)
		age := -1
		if m := maxAgeRe.FindStringSubmatch(v); m != nil {
			age, _ = strconv.Atoi(m[1])
		}
		switch {
		case age < 0:
			s.Add(report.StatusWarn, "HSTS senza max-age valido: %s", v)
		case age == 0:
			s.Add(report.StatusWarn, "HSTS con max-age=0: disattiva la protezione")
		case age < sixMonths:
			s.Add(report.StatusWarn, "HSTS con max-age di %d giorni: consigliati almeno 6 mesi", age/86400)
		default:
			s.Add(report.StatusOK, "HSTS attivo, max-age %d giorni", age/86400)
		}
		if strings.Contains(lv, "includesubdomains") {
			s.Add(report.StatusInfo, "HSTS: includeSubDomains presente")
		} else {
			s.Add(report.StatusInfo, "HSTS: includeSubDomains assente")
		}
		if strings.Contains(lv, "preload") {
			s.Add(report.StatusInfo, "HSTS: preload presente")
		}
	}

	// Content-Security-Policy.
	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		if h.Get("Content-Security-Policy-Report-Only") != "" {
			s.Add(report.StatusInfo, "Content-Security-Policy solo in modalità Report-Only")
		} else {
			s.Add(report.StatusInfo, "Content-Security-Policy assente")
		}
	} else {
		dirs := parseCSP(csp)
		script, ok := dirs["script-src"]
		if !ok {
			script = dirs["default-src"]
		}
		switch {
		case strings.Contains(script, "'unsafe-inline'") && !strings.Contains(script, "'nonce-") && !strings.Contains(script, "'sha"):
			s.Add(report.StatusWarn, "Content-Security-Policy presente ma consente script inline ('unsafe-inline')")
		case !ok && dirs["default-src"] == "":
			s.Add(report.StatusInfo, "Content-Security-Policy presente ma senza script-src né default-src")
		default:
			s.Add(report.StatusOK, "Content-Security-Policy presente")
		}
		if strings.Contains(script, "'unsafe-eval'") {
			s.Add(report.StatusWarn, "Content-Security-Policy consente 'unsafe-eval'")
		}
		if strings.Contains(csp, "'unsafe-inline'") && !strings.Contains(script, "'unsafe-inline'") {
			s.Add(report.StatusInfo, "'unsafe-inline' consentito per risorse diverse dagli script (es. stili)")
		}
	}

	if strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		s.Add(report.StatusOK, "X-Content-Type-Options: nosniff")
	} else {
		s.Add(report.StatusWarn, "X-Content-Type-Options: nosniff assente")
	}

	xfo := h.Get("X-Frame-Options")
	_, fa := parseCSP(csp)["frame-ancestors"]
	switch {
	case fa:
		s.Add(report.StatusOK, "Protezione dal clickjacking tramite CSP frame-ancestors")
	case xfo != "":
		s.Add(report.StatusOK, "X-Frame-Options: %s", xfo)
	default:
		s.Add(report.StatusWarn, "Nessuna protezione dal clickjacking (X-Frame-Options o CSP frame-ancestors)")
	}

	if v := h.Get("Referrer-Policy"); v != "" {
		if strings.Contains(strings.ToLower(v), "unsafe-url") {
			s.Add(report.StatusWarn, "Referrer-Policy: %s (invia l'URL completo anche ad altri siti)", v)
		} else {
			s.Add(report.StatusOK, "Referrer-Policy: %s", v)
		}
	} else {
		s.Add(report.StatusInfo, "Referrer-Policy assente (i browser usano strict-origin-when-cross-origin)")
	}

	if h.Get("Permissions-Policy") != "" {
		s.Add(report.StatusOK, "Permissions-Policy presente")
	} else {
		s.Add(report.StatusInfo, "Permissions-Policy assente")
	}
	return s
}

// parseCSP maps directive names to their (raw) source lists.
func parseCSP(csp string) map[string]string {
	m := map[string]string{}
	for _, d := range strings.Split(csp, ";") {
		f := strings.Fields(strings.TrimSpace(d))
		if len(f) == 0 {
			continue
		}
		name := strings.ToLower(f[0])
		if _, dup := m[name]; !dup {
			m[name] = strings.ToLower(strings.Join(f[1:], " "))
		}
	}
	return m
}

var hasVersion = regexp.MustCompile(`\d+\.\d+`)

func leakSection(h http.Header) *report.Section {
	s := report.New("leak", "Informazioni esposte")
	if v := h.Get("Server"); v != "" {
		if hasVersion.MatchString(v) {
			s.Add(report.StatusWarn, "Server rivela la versione del software: %s", v)
		} else {
			s.Add(report.StatusInfo, "Server: %s", v)
		}
	}
	for _, k := range []string{"X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator", "X-Runtime", "X-Drupal-Cache", "X-Varnish"} {
		v := h.Get(k)
		if v == "" {
			continue
		}
		st := report.StatusInfo
		if k == "X-Powered-By" || k == "X-AspNet-Version" || k == "X-AspNetMvc-Version" || hasVersion.MatchString(v) {
			st = report.StatusWarn
		}
		s.Add(st, "%s: %s", k, v)
	}
	if len(s.Findings) == 0 {
		s.Add(report.StatusOK, "Nessun header rivela software o versioni")
	}
	return s
}

func cookieSection(cookies []Cookie) *report.Section {
	s := report.New("cookies", "Cookie")
	if len(cookies) == 0 {
		s.Add(report.StatusInfo, "Nessun cookie impostato")
		return s
	}
	s.Details = cookies
	var noSecure, noHTTPOnly, noSameSite []string
	for _, c := range cookies {
		if !c.Secure {
			noSecure = append(noSecure, c.Name)
		}
		if !c.HttpOnly {
			noHTTPOnly = append(noHTTPOnly, c.Name)
		}
		if c.SameSite == "" {
			noSameSite = append(noSameSite, c.Name)
		}
		if c.SameSite == "None" && !c.Secure {
			s.Add(report.StatusWarn, "%s: SameSite=None senza Secure viene rifiutato dai browser", c.Name)
		}
	}
	if len(cookies) == 1 {
		s.Add(report.StatusInfo, "1 cookie impostato")
	} else {
		s.Add(report.StatusInfo, "%d cookie impostati", len(cookies))
	}
	if len(noSecure) > 0 {
		s.Add(report.StatusWarn, "Senza flag Secure: %s", strings.Join(noSecure, ", "))
	}
	if len(noHTTPOnly) > 0 {
		s.Add(report.StatusInfo, "Senza HttpOnly (leggibili da JavaScript): %s", strings.Join(noHTTPOnly, ", "))
	}
	if len(noSameSite) > 0 {
		s.Add(report.StatusInfo, "Senza SameSite (i browser applicano Lax): %s", strings.Join(noSameSite, ", "))
	}
	if len(noSecure) == 0 && len(noHTTPOnly) == 0 && len(noSameSite) == 0 {
		s.Add(report.StatusOK, "Tutti i cookie hanno Secure, HttpOnly e SameSite")
	}
	return s
}

func protocolSection(r *response) *report.Section {
	s := report.New("protocol", "Protocollo")
	if r.ProtoMajor == 2 {
		s.Add(report.StatusOK, "HTTP/2 negoziato")
	} else if r.TLS != nil {
		s.Add(report.StatusInfo, "%s: HTTP/2 non negoziato", r.Proto)
	} else {
		s.Add(report.StatusInfo, "%s in chiaro", r.Proto)
	}
	if alt := r.Header.Get("Alt-Svc"); strings.Contains(alt, "h3") {
		s.Add(report.StatusOK, "HTTP/3 annunciato (Alt-Svc: %s)", alt)
	} else {
		s.Add(report.StatusInfo, "HTTP/3 non annunciato")
	}
	if r.TLS != nil {
		s.Add(report.StatusInfo, "TLS: %s", tlsVersion(r))
	}
	return s
}

func cacheSection(h http.Header) *report.Section {
	s := report.New("cache", "Compressione e cache")
	if ce := h.Get("Content-Encoding"); ce != "" {
		s.Add(report.StatusOK, "Compressione: %s", ce)
	} else {
		s.Add(report.StatusInfo, "Risposta non compressa (richiesti gzip, br, zstd)")
	}
	if ct := h.Get("Content-Type"); ct != "" {
		s.Add(report.StatusInfo, "Content-Type: %s", ct)
	}
	found := false
	for _, k := range []string{"Cache-Control", "Expires", "ETag", "Last-Modified", "Age", "Vary", "CF-Cache-Status", "X-Cache"} {
		if v := h.Get(k); v != "" {
			s.Add(report.StatusInfo, "%s: %s", k, v)
			found = true
		}
	}
	if !found {
		s.Add(report.StatusInfo, "Nessun header di cache")
	}
	return s
}

func tlsVersion(r *response) string {
	return tls.VersionName(r.TLS.Version) + ", " + tls.CipherSuiteName(r.TLS.CipherSuite)
}
