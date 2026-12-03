package mailcheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

type MTASTSPolicy struct {
	Version string   `json:"version"`
	Mode    string   `json:"mode"`
	MX      []string `json:"mx"`
	MaxAge  int      `json:"max_age"`
	Raw     string   `json:"raw"`
}

var stsIDRe = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)

func (c *Checker) checkMTASTS(ctx context.Context, domain string, mx []MXHost) *Section {
	s := newSection("mta-sts", "MTA-STS")
	recs, err := c.txtWithPrefix(ctx, "_mta-sts."+domain, "v=STSv1")
	if err != nil {
		s.Add(StatusWarn, "Errore DNS: %v", err)
		return s
	}
	s.Records = recs
	switch {
	case len(recs) == 0:
		s.Add(StatusInfo, "MTA-STS non configurato: è facoltativo, ma impone TLS con certificato valido verso i tuoi MX e blocca gli attacchi di downgrade")
		return s
	case len(recs) > 1:
		s.Add(StatusFail, "Trovati %d record _mta-sts: ne è ammesso uno solo", len(recs))
		return s
	}
	checkSTSID(s, recs[0])

	url := "https://mta-sts." + domain + "/.well-known/mta-sts.txt"
	pol, ctype, err := c.fetchPolicy(ctx, url)
	if err != nil {
		s.Add(StatusFail, "Impossibile scaricare la policy da %s: %v", url, err)
		return s
	}
	s.Details = pol
	if ctype != "text/plain" {
		s.Add(StatusWarn, "Content-Type %q: la RFC 8461 richiede text/plain", ctype)
	}
	evalMTASTSPolicy(s, pol, mx)
	return s
}

func checkSTSID(s *Section, rec string) {
	if id, _ := parseTags(rec).get("id"); !stsIDRe.MatchString(id) {
		s.Add(StatusFail, "id=%q non valido: servono da 1 a 32 caratteri alfanumerici", id)
	}
}

// evalMTASTSPolicy checks mode, max_age and MX coverage of a parsed policy.
func evalMTASTSPolicy(s *Section, pol *MTASTSPolicy, mx []MXHost) {
	switch pol.Mode {
	case "enforce":
		s.Add(StatusOK, "mode=enforce: i mittenti compatibili consegnano solo via TLS verificato")
	case "testing":
		s.Add(StatusWarn, "mode=testing: i problemi vengono solo segnalati (TLS-RPT), non bloccati")
	case "none":
		s.Add(StatusWarn, "mode=none: policy disattivata")
	}
	if pol.MaxAge < 86400 {
		s.Add(StatusWarn, "max_age=%d: troppo basso, consigliate almeno una o due settimane (604800+)", pol.MaxAge)
	}
	if pol.Mode != "none" {
		for _, h := range mx {
			if !policyCovers(pol.MX, h.Host) {
				st := StatusWarn
				if pol.Mode == "enforce" {
					st = StatusFail
				}
				s.Add(st, "L'MX %s non è elencato nella policy: in enforce la consegna verso di lui fallirebbe", trimDot(h.Host))
			}
		}
	}
}

func (c *Checker) fetchPolicy(ctx context.Context, url string) (*MTASTSPolicy, string, error) {
	if c.HTTP == nil {
		return nil, "", errors.New("client HTTP non configurato")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, "", fmt.Errorf("HTTP %d: i redirect non sono ammessi", resp.StatusCode)
		}
		return nil, "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	ctype, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, ctype, err
	}
	pol, err := ParseMTASTSPolicy(string(body))
	return pol, ctype, err
}

// ParseMTASTSPolicy parses and validates the body of mta-sts.txt (RFC 8461 §3.2).
func ParseMTASTSPolicy(body string) (*MTASTSPolicy, error) {
	p := &MTASTSPolicy{Raw: body, MaxAge: -1}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("riga non valida: %q", line)
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "version":
			p.Version = v
		case "mode":
			p.Mode = v
		case "mx":
			p.MX = append(p.MX, v)
		case "max_age":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || n > 31557600 {
				return nil, fmt.Errorf("max_age non valido: %q", v)
			}
			p.MaxAge = n
		}
	}
	switch {
	case p.Version != "STSv1":
		return nil, errors.New("manca version: STSv1")
	case p.Mode != "enforce" && p.Mode != "testing" && p.Mode != "none":
		return nil, fmt.Errorf("mode non valido: %q", p.Mode)
	case p.MaxAge < 0:
		return nil, errors.New("manca max_age")
	case p.Mode != "none" && len(p.MX) == 0:
		return nil, errors.New("nessuna riga mx")
	}
	return p, nil
}

func policyCovers(patterns []string, host string) bool {
	for _, p := range patterns {
		if mxMatches(p, host) {
			return true
		}
	}
	return false
}

// mxMatches implements RFC 8461 §4.1: "*.example.com" matches exactly one
// extra leftmost label.
func mxMatches(pattern, host string) bool {
	pattern = strings.ToLower(trimDot(pattern))
	host = strings.ToLower(trimDot(host))
	if suffix, ok := strings.CutPrefix(pattern, "*."); ok {
		_, rest, ok := strings.Cut(host, ".")
		return ok && rest == suffix
	}
	return pattern == host
}
