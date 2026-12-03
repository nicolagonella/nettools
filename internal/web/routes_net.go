package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/httpcheck"
	"strumentiweb/internal/netguard"
	"strumentiweb/internal/portcheck"
	"strumentiweb/internal/tlscheck"
)

// TLS, HTTP, porte.
func (s *Server) netRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/tls", s.handleTLS)
	mux.HandleFunc("GET /api/http", s.handleHTTPCheck)
	mux.HandleFunc("GET /api/ports", s.handlePorts)
}

// netTarget is a user-supplied host resolved to the single address to test.
type netTarget struct {
	Host      string     `json:"host"`
	IP        netip.Addr `json:"-"`
	Addresses []string   `json:"addresses,omitempty"`
	Note      string     `json:"note,omitempty"`
}

// parseNetHost accepts a name, an IP (also in brackets) or a URL and returns
// the normalized host.
func parseNetHost(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", errors.New("host non valido")
		}
		raw = u.Hostname()
	}
	raw = strings.TrimSuffix(strings.TrimPrefix(raw, "["), "]")
	if raw == "" {
		return "", errors.New("host mancante")
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		return ip.Unmap().String(), nil
	}
	name, err := dnsq.NormalizeName(raw)
	if err != nil {
		return "", err
	}
	if !strings.Contains(name, ".") || strings.Contains(name, "*") {
		return "", fmt.Errorf("nome host non valido: %s", name)
	}
	return name, nil
}

// resolveNetTarget resolves host with the configured resolver and picks the
// first public IPv4 address (IPv6 only as a fallback: production has no IPv6).
// Private and reserved targets are refused with a clear message; the
// netguard dialer would refuse them anyway.
func (s *Server) resolveNetTarget(ctx context.Context, host string) (*netTarget, error) {
	t := &netTarget{Host: host}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !netguard.IsPublic(ip) {
			return nil, fmt.Errorf("%s è un indirizzo privato o riservato: non consentito", ip)
		}
		t.IP = ip
		return t, nil
	}
	var mu sync.Mutex
	var addrs []netip.Addr
	var errs []error
	var wg sync.WaitGroup
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		wg.Go(func() {
			res, err := s.DNS.Query(ctx, host, qt)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
				return
			}
			for _, v := range res.Values(dnsq.TypeName(qt)) {
				if ip, err := netip.ParseAddr(v); err == nil {
					addrs = append(addrs, ip)
				}
			}
		})
	}
	wg.Wait()
	slices.SortStableFunc(addrs, func(a, b netip.Addr) int {
		switch {
		case a.Is4() && !b.Is4():
			return -1
		case !a.Is4() && b.Is4():
			return 1
		}
		return 0
	})
	for _, a := range addrs {
		t.Addresses = append(t.Addresses, a.String())
	}
	if len(addrs) == 0 {
		if len(errs) > 0 {
			return nil, fmt.Errorf("risoluzione di %s fallita: %v", host, errs[0])
		}
		return nil, fmt.Errorf("nessun indirizzo A/AAAA per %s", host)
	}
	for _, a := range addrs {
		if netguard.IsPublic(a) {
			t.IP = a
			break
		}
	}
	if !t.IP.IsValid() {
		return nil, fmt.Errorf("%s risolve solo in indirizzi privati o riservati (%s): non consentito", host, strings.Join(t.Addresses, ", "))
	}
	if len(addrs) > 1 {
		t.Note = fmt.Sprintf("%s ha %d indirizzi: testato %s", host, len(addrs), t.IP)
	}
	return t, nil
}

// GET /api/tls?host=example.com&port=443&starttls=auto
func (s *Server) handleTLS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	host, err := parseNetHost(q.Get("host"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	port := 443
	if p := strings.TrimSpace(q.Get("port")); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			writeError(w, http.StatusBadRequest, "porta non valida")
			return
		}
	}
	st := strings.ToLower(strings.TrimSpace(q.Get("starttls")))
	if st == "" || st == "auto" {
		st = tlscheck.AutoStartTLS(port)
	} else if !slices.Contains(tlscheck.Protocols, st) {
		writeError(w, http.StatusBadRequest, "protocollo STARTTLS non valido: "+st)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	t, err := s.resolveNetTarget(ctx, host)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c := &tlscheck.Checker{Dial: s.Dial, ProbeTimeout: 12 * time.Second}
	if s.Mail != nil {
		c.EHLOName = s.Mail.EHLOName
	}
	rep, err := c.Check(ctx, tlscheck.Target{Host: host, IP: t.IP, Port: port, StartTLS: st})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, struct {
		*tlscheck.Report
		Addresses []string `json:"addresses,omitempty"`
		Note      string   `json:"note,omitempty"`
	}{rep, t.Addresses, t.Note})
}

// GET /api/http?url=https://example.com/
func (s *Server) handleHTTPCheck(w http.ResponseWriter, r *http.Request) {
	u, err := httpcheck.NormalizeURL(r.URL.Query().Get("url"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	host, err := parseNetHost(u.Hostname())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	// Early, readable refusal of private targets; redirect hops are still
	// checked by the netguard dialer at connect time.
	if _, err := s.resolveNetTarget(ctx, host); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c := &httpcheck.Checker{Dial: s.Dial, Timeout: 10 * time.Second}
	rep, err := c.Check(ctx, u)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, rep)
}

// GET /api/ports?host=example.com&ports=22,80,8000-8010
func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	host, err := parseNetHost(q.Get("host"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ports, err := portcheck.ParsePorts(q.Get("ports"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	t, err := s.resolveNetTarget(ctx, host)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c := &portcheck.Checker{Dial: s.Dial}
	rep := c.Scan(ctx, host, t.IP, ports)
	writeJSON(w, struct {
		*portcheck.Report
		Addresses []string `json:"addresses,omitempty"`
		Note      string   `json:"note,omitempty"`
	}{rep, t.Addresses, t.Note})
}
