package web

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"strumentiweb/internal/dnsbl"
	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/mailcheck"
	"strumentiweb/internal/mailheaders"
)

// Blacklist, analisi header, validazione record.
func (s *Server) mailToolRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/blacklist", s.handleBlacklist)
	mux.HandleFunc("POST /api/headers", s.handleHeaders)
	mux.HandleFunc("POST /api/validate", s.handleValidate)
}

// GET /api/blacklist?q=192.0.2.1|2001:db8::1|example.com
func (s *Server) handleBlacklist(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if _, _, err := dnsbl.ParseQuery(q); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	rep, err := (&dnsbl.Checker{DNS: s.DNS}).Check(ctx, q)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{"report": rep, "resolver": s.DNS.Server})
}

// POST /api/headers {"headers": "...", "blacklist": true}
// With blacklist the IP that delivered the message (newest public hop) is
// checked on the DNSBLs; nothing else from the headers is looked up.
func (s *Server) handleHeaders(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Headers   string `json:"headers"`
		Blacklist bool   `json:"blacklist"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Headers) == "" {
		writeError(w, http.StatusBadRequest, "incolla gli header del messaggio")
		return
	}
	a, err := mailheaders.Analyze(req.Headers)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Blacklist && a.OriginIP != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		ip := netip.MustParseAddr(a.OriginIP)
		res := (&dnsbl.Checker{DNS: s.DNS}).CheckIPs(ctx, []netip.Addr{ip})
		sec := dnsbl.BuildSection("blacklist", "Blacklist IP di origine ("+a.OriginIP+")", res)
		a.Sections = append(a.Sections, sec)
	}
	writeJSON(w, a)
}

// POST /api/validate {"type": "spf", "domain": "example.com", "value": "v=spf1 ...", "policy": "..."}
// policy (the mta-sts.txt body) is used only with type mta-sts.
func (s *Server) handleValidate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Type   string `json:"type"`
		Domain string `json:"domain"`
		Value  string `json:"value"`
		Policy string `json:"policy"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	req.Type = strings.ToLower(strings.TrimSpace(req.Type))
	if !slices.Contains(mailcheck.ValidateTypes, req.Type) {
		writeError(w, http.StatusBadRequest, "tipo non supportato: "+req.Type)
		return
	}
	domain := ""
	if strings.TrimSpace(req.Domain) != "" {
		d, err := dnsq.NormalizeName(req.Domain)
		if err != nil || !strings.Contains(d, ".") || strings.Contains(d, "*") {
			writeError(w, http.StatusBadRequest, "dominio non valido")
			return
		}
		domain = d
	}
	if len(req.Value) > 8192 || len(req.Policy) > 64<<10 {
		writeError(w, http.StatusBadRequest, "record troppo lungo")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	sec, err := s.Mail.Validate(ctx, req.Type, domain, req.Value, req.Policy)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, sec)
}
