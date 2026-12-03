package web

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/miekg/dns"

	"strumentiweb/internal/decode"
)

// Decoder, il mio IP.
func (s *Server) utilRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/decode", s.handleDecode)
	mux.HandleFunc("GET /api/myip", s.handleMyIP)
}

// POST /api/decode {"pem": "..."}: certificates, CSRs, CRLs and keys.
// The body may contain private keys: it is never logged or stored.
func (s *Server) handleDecode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PEM string `json:"pem"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	res, err := decode.Decode(req.PEM, time.Now())
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, res)
}

type headerKV struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type myIPResponse struct {
	IP             string     `json:"ip"`
	Source         string     `json:"source"` // "cloudflare" or "diretto"
	Version        string     `json:"version"`
	Private        bool       `json:"private"`
	Cloudflare     bool       `json:"cloudflare"`
	Country        string     `json:"country,omitempty"`
	Ray            string     `json:"ray,omitempty"`
	User           string     `json:"user,omitempty"`
	RemoteAddr     string     `json:"remote_addr"`
	ForwardedFor   string     `json:"forwarded_for,omitempty"`
	PTR            []string   `json:"ptr,omitempty"`
	PTRError       string     `json:"ptr_error,omitempty"`
	UserAgent      string     `json:"user_agent,omitempty"`
	AcceptLanguage string     `json:"accept_language,omitempty"`
	Proto          string     `json:"proto"`
	Headers        []headerKV `json:"headers"`
}

// GET /api/myip: the client address as seen by the app. Through the tunnel
// it is the Cf-Connecting-IP declared by Cloudflare (the app cannot verify
// it, which is acceptable here); from the LAN it is the TCP peer.
func (s *Server) handleMyIP(w http.ResponseWriter, r *http.Request) {
	resp := myIPResponse{
		RemoteAddr:     r.RemoteAddr,
		Source:         "diretto",
		Country:        r.Header.Get("Cf-Ipcountry"),
		Ray:            r.Header.Get("Cf-Ray"),
		User:           r.Header.Get("Cf-Access-Authenticated-User-Email"),
		ForwardedFor:   r.Header.Get("X-Forwarded-For"),
		UserAgent:      r.UserAgent(),
		AcceptLanguage: r.Header.Get("Accept-Language"),
		Proto:          r.Proto,
		Headers:        debugHeaders(r.Header),
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, _ := netip.ParseAddr(host)
	if cf, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip"))); err == nil {
		ip = cf
		resp.Source = "cloudflare"
		resp.Cloudflare = true
	}
	ip = ip.Unmap()
	if ip.IsValid() {
		resp.IP = ip.String()
		resp.Version = "IPv4"
		if ip.Is6() {
			resp.Version = "IPv6"
		}
		resp.Private = !isPublic(ip)
		if !resp.Private && s.DNS != nil {
			resp.PTR, resp.PTRError = s.lookupPTR(r.Context(), ip)
		}
	}
	writeJSON(w, resp)
}

func (s *Server) lookupPTR(ctx context.Context, ip netip.Addr) ([]string, string) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	name, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return nil, err.Error()
	}
	res, err := s.DNS.Query(ctx, name, dns.TypePTR)
	if err != nil {
		return nil, err.Error()
	}
	var ptr []string
	for _, v := range res.Values("PTR") {
		ptr = append(ptr, strings.TrimSuffix(v, "."))
	}
	if len(ptr) == 0 && res.Rcode != "NOERROR" && res.Rcode != "NXDOMAIN" {
		return nil, res.Rcode
	}
	return ptr, ""
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func isPublic(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !cgnat.Contains(ip)
}

// debugHeaders returns the request headers sorted by name, without
// cookies and credentials.
func debugHeaders(h http.Header) []headerKV {
	out := []headerKV{}
	for name, vals := range h {
		l := strings.ToLower(name)
		if strings.Contains(l, "cookie") || strings.Contains(l, "authorization") || l == "cf-access-jwt-assertion" {
			continue
		}
		out = append(out, headerKV{Name: name, Value: strings.Join(vals, ", ")})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
