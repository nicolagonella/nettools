// Package web serves the embedded static frontend and the JSON API.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/mailcheck"
)

//go:embed static
var staticFS embed.FS

type Server struct {
	// RateEvery is the minimum interval between two API requests of the same
	// client (see ratelimit.go); zero disables the limit.
	RateEvery time.Duration

	DNS  *dnsq.Client
	Mail *mailcheck.Checker
	Log  *slog.Logger
	// Dial and HTTP are the netguard-protected network primitives: every
	// connection towards a user-chosen host must use them.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	HTTP *http.Client
}

// Record types queried when the UI asks for type=ALL.
var allTypes = []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeNS, dns.TypeTXT, dns.TypeSOA, dns.TypeCAA}

var selectorRe = regexp.MustCompile(`^[a-z0-9_-]+(\.[a-z0-9_-]+)*$`)

func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(staticFS, "static")
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(static))
	mux.HandleFunc("GET /api/dns", s.handleDNS)
	mux.HandleFunc("GET /api/mail", s.handleMail)
	s.dnsRoutes(mux)
	s.mailToolRoutes(mux)
	s.netRoutes(mux)
	s.utilRoutes(mux)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	var h http.Handler = mux
	if s.RateEvery > 0 {
		h = newRateLimiter(s.RateEvery, 1).limitAPI(h)
	}
	return s.logRequests(securityHeaders(h))
}

type dnsItem struct {
	Type   string       `json:"type"`
	Result *dnsq.Result `json:"result,omitempty"`
	Error  string       `json:"error,omitempty"`
}

// GET /api/dns?name=example.com&type=MX|ALL&server=local|1.1.1.1|compare
// An IP address as name becomes a PTR query.
func (s *Server) handleDNS(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	raw := strings.TrimSpace(q.Get("name"))
	typ := strings.ToUpper(strings.TrimSpace(q.Get("type")))
	if typ == "" {
		typ = "A"
	}

	var name string
	if ip, err := netip.ParseAddr(raw); err == nil {
		name, _ = dns.ReverseAddr(ip.String())
		typ = "PTR"
	} else if name, err = dnsq.NormalizeName(raw); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	types := allTypes
	if typ != "ALL" {
		t, ok := dnsq.ParseType(typ)
		if !ok {
			writeError(w, http.StatusBadRequest, "tipo di record sconosciuto: "+typ)
			return
		}
		types = []uint16{t}
	}

	// server=compare: the same query on every resolver of compareResolvers,
	// in one request (it counts once for the rate limit).
	if q.Get("server") == "compare" {
		out := make([]compareItem, len(compareResolvers))
		var wg sync.WaitGroup
		for i, id := range compareResolvers {
			wg.Go(func() {
				server := s.DNS.Server
				if id != "local" {
					server, _ = dnsq.ServerAddr(id)
				}
				out[i] = compareItem{ID: id, Server: server, Results: s.queryTypes(ctx, server, name, types)}
			})
		}
		wg.Wait()
		writeJSON(w, map[string]any{"name": name, "compare": out})
		return
	}

	server := s.DNS.Server
	if sv := q.Get("server"); sv != "" && sv != "local" {
		addr, err := dnsq.ServerAddr(sv)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		server = addr
	}
	writeJSON(w, map[string]any{"name": name, "server": server, "results": s.queryTypes(ctx, server, name, types)})
}

// Resolvers of the DNS page's "Confronta resolver" (ids as in dns.js RESOLVERS).
var compareResolvers = []string{"local", "1.1.1.1", "8.8.8.8", "9.9.9.9", "208.67.222.222"}

type compareItem struct {
	ID      string    `json:"id"`
	Server  string    `json:"server"`
	Results []dnsItem `json:"results"`
}

// queryTypes runs one query per type against server, in parallel.
func (s *Server) queryTypes(ctx context.Context, server, name string, types []uint16) []dnsItem {
	items := make([]dnsItem, len(types))
	var wg sync.WaitGroup
	for i, t := range types {
		wg.Go(func() {
			items[i].Type = dnsq.TypeName(t)
			res, err := s.DNS.QueryServer(ctx, server, name, t)
			if err != nil {
				items[i].Error = err.Error()
				return
			}
			items[i].Result = res
		})
	}
	wg.Wait()
	return items
}

// GET /api/mail?domain=example.com&selectors=s1,s2&smtp=0
func (s *Server) handleMail(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	domain, err := dnsq.NormalizeName(q.Get("domain"))
	if err != nil || !strings.Contains(domain, ".") {
		writeError(w, http.StatusBadRequest, "dominio non valido")
		return
	}
	var sels []string
	for _, f := range strings.FieldsFunc(strings.ToLower(q.Get("selectors")), func(r rune) bool { return r == ',' || r == ' ' }) {
		if !selectorRe.MatchString(f) {
			writeError(w, http.StatusBadRequest, "selettore DKIM non valido: "+f)
			return
		}
		sels = append(sels, f)
	}
	if len(sels) > 20 {
		writeError(w, http.StatusBadRequest, "massimo 20 selettori")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	rep := s.Mail.Check(ctx, domain, mailcheck.Options{Selectors: sels, SMTP: q.Get("smtp") != "0"})
	writeJSON(w, rep)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}

// maxBody limits POST bodies (pasted headers, certificates, ...).
const maxBody = 512 << 10

// readJSON decodes a JSON POST body of at most maxBody bytes into v,
// writing a 400 and returning false on error.
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "richiesta non valida: "+err.Error())
		return false
	}
	return true
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		if strings.HasPrefix(r.URL.Path, "/api/") {
			// Cf-Access-Authenticated-User-Email is set by Cloudflare Access.
			s.Log.Info("api", "path", r.URL.Path, "query", r.URL.RawQuery,
				"user", r.Header.Get("Cf-Access-Authenticated-User-Email"),
				"ms", time.Since(start).Milliseconds())
		}
	})
}
