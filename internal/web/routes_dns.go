package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/netguard"
	"strumentiweb/internal/rdap"
	"strumentiweb/internal/zonecheck"
)

// Zona/DNSSEC, propagazione, whois (RDAP).
func (s *Server) dnsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/zone", s.handleZone)
	mux.HandleFunc("GET /api/propagation", s.handlePropagation)
	mux.HandleFunc("GET /api/whois", s.handleWhois)
}

// GET /api/zone?domain=example.com
func (s *Server) handleZone(w http.ResponseWriter, r *http.Request) {
	domain, err := dnsq.NormalizeName(r.URL.Query().Get("domain"))
	if err != nil || !strings.Contains(domain, ".") || strings.Contains(domain, "*") {
		writeError(w, http.StatusBadRequest, "dominio non valido")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	rep, err := zonecheck.New(s.DNS).Check(ctx, domain)
	if err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, zonecheck.ErrNotFound) {
			code = http.StatusNotFound
		}
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, rep)
}

type publicResolver struct {
	Name, Country, IP string
}

// Well-known public resolvers queried by the propagation check.
var publicResolvers = []publicResolver{
	{"Cloudflare", "US", "1.1.1.1"},
	{"Google", "US", "8.8.8.8"},
	{"Quad9", "CH", "9.9.9.9"},
	{"OpenDNS", "US", "208.67.222.222"},
	{"AdGuard", "CY", "94.140.14.140"},
	{"Control D", "CA", "76.76.2.0"},
	{"DNS.WATCH", "DE", "84.200.69.80"},
	{"Yandex", "RU", "77.88.8.8"},
	{"114DNS", "CN", "114.114.114.114"},
	{"AliDNS", "CN", "223.5.5.5"},
	{"Level3 / Lumen", "US", "4.2.2.1"},
	{"UltraDNS (Vercara/Neustar)", "US", "156.154.70.1"},
	{"CleanBrowsing", "US", "185.228.168.9"},
	{"Comodo", "US", "8.26.56.26"},
}

type propagationItem struct {
	Name    string   `json:"name"`
	Country string   `json:"country"`
	IP      string   `json:"ip"`
	Rcode   string   `json:"rcode,omitempty"`
	Answers []string `json:"answers"`
	TTL     *uint32  `json:"ttl,omitempty"`
	RTTms   int64    `json:"rtt_ms"`
	Error   string   `json:"error,omitempty"`
}

// GET /api/propagation?name=example.com&type=A
func (s *Server) handlePropagation(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	name, err := dnsq.NormalizeName(q.Get("name"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	typ := strings.ToUpper(strings.TrimSpace(q.Get("type")))
	if typ == "" {
		typ = "A"
	}
	qtype, ok := dnsq.ParseType(typ)
	if !ok || qtype == dns.TypeANY || qtype == dns.TypeAXFR || qtype == dns.TypeIXFR {
		writeError(w, http.StatusBadRequest, "tipo di record non valido: "+typ)
		return
	}

	list := append([]publicResolver{{"Locale", "—", s.DNS.Server}}, publicResolvers...)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	items := make([]propagationItem, len(list))
	var wg sync.WaitGroup
	for i, pr := range list {
		wg.Go(func() {
			it := &items[i]
			it.Name, it.Country, it.IP, it.Answers = pr.Name, pr.Country, pr.IP, []string{}
			server := pr.IP
			if i > 0 {
				server, _ = dnsq.ServerAddr(pr.IP)
			}
			if i == 0 {
				it.IP = strings.TrimSuffix(server, ":53")
			}
			qctx, qcancel := context.WithTimeout(ctx, 4*time.Second)
			defer qcancel()
			res, err := s.DNS.QueryServer(qctx, server, name, qtype)
			if err != nil {
				it.Error = shortDNSError(err)
				return
			}
			it.Rcode, it.RTTms = res.Rcode, res.RTTms
			for _, a := range res.Answer {
				if a.Type != typ {
					continue
				}
				it.Answers = append(it.Answers, a.Data)
				if it.TTL == nil || a.TTL < *it.TTL {
					ttl := a.TTL
					it.TTL = &ttl
				}
			}
			slices.Sort(it.Answers)
			it.Answers = slices.Compact(it.Answers)
		})
	}
	wg.Wait()
	writeJSON(w, map[string]any{"name": name, "type": typ, "results": items})
}

func shortDNSError(err error) string {
	msg := err.Error()
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout"):
		return "timeout"
	case strings.Contains(msg, "refused"):
		return "connessione rifiutata"
	}
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		return msg[i+2:]
	}
	return msg
}

// The RDAP client keeps the IANA bootstrap files cached, so it is shared.
var rdapClient = sync.OnceValue(func() *rdap.Client {
	c := rdap.New(netguard.HTTPClientRedirects(10*time.Second, 5))
	c.Dial = netguard.Dialer(10 * time.Second).DialContext // port-43 whois fallback
	return c
})

// GET /api/whois?q=example.com|8.8.8.8|AS3269
func (s *Server) handleWhois(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" || len(q) > 255 {
		writeError(w, http.StatusBadRequest, "inserisci un dominio, un IP o un ASN")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	res, err := rdapClient().Lookup(ctx, q)
	if err != nil {
		code := http.StatusBadGateway
		var e *rdap.Error
		if errors.As(err, &e) {
			code = e.Status
		}
		writeError(w, code, err.Error())
		return
	}
	writeJSON(w, res)
}
