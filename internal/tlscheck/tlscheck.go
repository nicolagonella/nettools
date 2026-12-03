// Package tlscheck inspects the TLS configuration of a server: certificate
// chain, supported protocol versions, negotiated ciphers, OCSP stapling and
// ALPN. Plain TLS and STARTTLS (SMTP, IMAP, POP3, FTP, XMPP) are supported.
//
// Every connection goes through the injected Dial function: in production it
// is the netguard dialer, so private and reserved addresses are refused.
package tlscheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"strumentiweb/internal/report"
)

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type Checker struct {
	Dial DialFunc
	// Roots used for chain verification; nil means the system roots.
	Roots *x509.CertPool
	// EHLOName is the name sent in SMTP EHLO and XMPP stream headers.
	EHLOName string
	// ProbeTimeout bounds each single connection + handshake (default 10s).
	ProbeTimeout time.Duration
	// Now is used for validity checks (default time.Now).
	Now func() time.Time
}

// Target is what to connect to. Host is the name given by the user (used for
// SNI and hostname verification when it is not an IP), IP the address dialed.
type Target struct {
	Host     string
	IP       netip.Addr
	Port     int
	StartTLS string // none, smtp, imap, pop3, ftp, xmpp (already resolved from auto)
}

type Report struct {
	Host       string            `json:"host"`
	IP         string            `json:"ip"`
	Port       int               `json:"port"`
	StartTLS   string            `json:"starttls"`
	SNI        string            `json:"sni,omitempty"`
	DurationMs int64             `json:"duration_ms"`
	Sections   []*report.Section `json:"sections"`
}

// Protocols lists the STARTTLS variants understood by Check.
var Protocols = []string{"none", "smtp", "imap", "pop3", "ftp", "xmpp"}

// AutoStartTLS picks the STARTTLS protocol from a well-known port.
func AutoStartTLS(port int) string {
	switch port {
	case 25, 587:
		return "smtp"
	case 143:
		return "imap"
	case 110:
		return "pop3"
	case 21:
		return "ftp"
	case 5222, 5269:
		return "xmpp"
	}
	return "none"
}

var versions = []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}

// allSuites offers every TLS 1.0-1.2 suite Go implements, insecure ones
// included, so that old servers can still be inspected.
var allSuites = func() []uint16 {
	var ids []uint16
	for _, cs := range tls.CipherSuites() {
		ids = append(ids, cs.ID)
	}
	for _, cs := range tls.InsecureCipherSuites() {
		ids = append(ids, cs.ID)
	}
	return ids
}()

var insecureSuite = func() map[uint16]bool {
	m := map[uint16]bool{}
	for _, cs := range tls.InsecureCipherSuites() {
		m[cs.ID] = true
	}
	return m
}()

// probe is the outcome of one handshake limited to a single TLS version.
type probe struct {
	version uint16
	stage   string // where it failed: dial, starttls, handshake ("" = success)
	err     error
	state   tls.ConnectionState
	ms      int64
}

// ProtocolResult is one row of the protocols table.
type ProtocolResult struct {
	Version   string `json:"version"`
	Supported *bool  `json:"supported"` // nil = unknown (connection failed)
	Cipher    string `json:"cipher,omitempty"`
	Insecure  bool   `json:"insecure_cipher,omitempty"`
	Error     string `json:"error,omitempty"`
	Ms        int64  `json:"ms"`
}

// Check runs the version probes concurrently and builds the report. It
// returns an error only when no connection could be established at all.
func (c *Checker) Check(ctx context.Context, t Target) (*Report, error) {
	start := time.Now()
	if c.Dial == nil {
		return nil, errors.New("dialer non configurato")
	}
	sni := ""
	if _, err := netip.ParseAddr(t.Host); err != nil {
		sni = t.Host
	}
	rep := &Report{Host: t.Host, IP: t.IP.String(), Port: t.Port, StartTLS: t.StartTLS, SNI: sni}

	probes := make([]probe, len(versions))
	var wg sync.WaitGroup
	for i, v := range versions {
		wg.Go(func() { probes[i] = c.probe(ctx, t, sni, v) })
	}
	wg.Wait()

	// The most recent successful handshake is the reference connection.
	var best *probe
	connected := false
	for i := range probes {
		p := &probes[i]
		if p.stage != "dial" {
			connected = true
		}
		if p.err == nil {
			best = p
		}
	}
	if !connected {
		return nil, fmt.Errorf("connessione a %s fallita: %v", net.JoinHostPort(rep.IP, strconv.Itoa(t.Port)), probes[0].err)
	}
	if best == nil {
		// Same pre-handshake failure everywhere (e.g. no STARTTLS): report it plainly.
		allStartTLS := true
		for _, p := range probes {
			if p.stage != "starttls" {
				allStartTLS = false
			}
		}
		if allStartTLS {
			return nil, fmt.Errorf("STARTTLS (%s): %v", t.StartTLS, probes[0].err)
		}
	}

	if best != nil {
		rep.Sections = append(rep.Sections, c.certSection(best.state, t.Host, sni == ""))
	}
	rep.Sections = append(rep.Sections, protocolSection(probes))
	if best != nil {
		rep.Sections = append(rep.Sections, extraSection(best, t.StartTLS))
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

func (c *Checker) probe(ctx context.Context, t Target, sni string, v uint16) (p probe) {
	p.version = v
	start := time.Now()
	defer func() { p.ms = time.Since(start).Milliseconds() }()
	to := c.ProbeTimeout
	if to == 0 {
		to = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(t.IP.String(), strconv.Itoa(t.Port)))
	if err != nil {
		p.stage, p.err = "dial", err
		return
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if t.StartTLS != "" && t.StartTLS != "none" {
		name := c.EHLOName
		if name == "" {
			name = "localhost"
		}
		if err := startTLS(conn, t.StartTLS, t.Host, name); err != nil {
			p.stage, p.err = "starttls", err
			return
		}
	}
	cfg := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, //nolint:gosec // the chain is verified by hand in certSection
		MinVersion:         v,
		MaxVersion:         v,
		CipherSuites:       allSuites,
	}
	if t.StartTLS == "" || t.StartTLS == "none" {
		cfg.NextProtos = []string{"h2", "http/1.1"}
	}
	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		p.stage, p.err = "handshake", err
		return
	}
	p.state = tc.ConnectionState()
	_ = tc.Close()
	return
}

func protocolSection(probes []probe) *report.Section {
	s := report.New("protocols", "Protocolli e cifrari")
	rows := make([]ProtocolResult, 0, len(probes))
	sup := map[uint16]bool{}
	for _, p := range probes {
		r := ProtocolResult{Version: tls.VersionName(p.version), Ms: p.ms}
		switch {
		case p.err == nil:
			yes := true
			r.Supported = &yes
			r.Cipher = tls.CipherSuiteName(p.state.CipherSuite)
			r.Insecure = insecureSuite[p.state.CipherSuite]
			sup[p.version] = true
		case p.stage == "handshake":
			no := false
			r.Supported = &no
			r.Error = shortTLSError(p.err)
		default:
			r.Error = p.err.Error()
		}
		rows = append(rows, r)
	}
	s.Details = rows

	switch {
	case !sup[tls.VersionTLS12] && !sup[tls.VersionTLS13]:
		if len(sup) == 0 {
			s.Add(report.StatusFail, "Nessuna versione di TLS negoziata")
		} else {
			s.Add(report.StatusFail, "Né TLS 1.2 né TLS 1.3 supportati: solo versioni obsolete")
		}
	case sup[tls.VersionTLS13]:
		s.Add(report.StatusOK, "TLS 1.3 supportato")
	default:
		s.Add(report.StatusOK, "TLS 1.2 supportato")
	}
	if sup[tls.VersionTLS12] && !sup[tls.VersionTLS13] {
		s.Add(report.StatusInfo, "TLS 1.3 non supportato")
	}
	for _, v := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		if sup[v] {
			s.Add(report.StatusWarn, "%s abilitato: protocollo obsoleto (RFC 8996), da disattivare", tls.VersionName(v))
		}
	}
	for _, r := range rows {
		if r.Insecure {
			s.Add(report.StatusWarn, "Con %s viene negoziato un cifrario debole: %s", r.Version, r.Cipher)
		}
		if r.Supported == nil {
			s.Add(report.StatusWarn, "%s: test non riuscito (%s)", r.Version, r.Error)
		}
	}
	return s
}

func extraSection(p *probe, starttls string) *report.Section {
	s := report.New("extra", "Connessione")
	st := p.state
	d := map[string]any{
		"version":   tls.VersionName(st.Version),
		"cipher":    tls.CipherSuiteName(st.CipherSuite),
		"ocsp":      len(st.OCSPResponse) > 0,
		"ocsp_size": len(st.OCSPResponse),
		"alpn":      st.NegotiatedProtocol,
		"ms":        p.ms,
	}
	if st.CurveID != 0 {
		d["group"] = st.CurveID.String()
	}
	s.Details = d
	s.Add(report.StatusInfo, "Connessione di riferimento: %s, %s", tls.VersionName(st.Version), tls.CipherSuiteName(st.CipherSuite))
	if len(st.OCSPResponse) > 0 {
		s.Add(report.StatusOK, "OCSP stapling attivo (%d byte)", len(st.OCSPResponse))
	} else {
		s.Add(report.StatusInfo, "OCSP stapling non presente")
	}
	if starttls == "" || starttls == "none" {
		switch st.NegotiatedProtocol {
		case "":
			s.Add(report.StatusInfo, "ALPN: nessun protocollo negoziato (offerti h2, http/1.1)")
		case "h2":
			s.Add(report.StatusOK, "ALPN: negoziato h2 (HTTP/2)")
		default:
			s.Add(report.StatusInfo, "ALPN: negoziato %s", st.NegotiatedProtocol)
		}
	}
	return s
}

// shortTLSError strips the noise from handshake errors for the table.
func shortTLSError(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "protocol version"):
		return "versione non supportata dal server"
	case strings.Contains(msg, "handshake failure"):
		return "handshake rifiutato (nessun cifrario o versione in comune)"
	case strings.Contains(msg, "connection reset"):
		return "connessione chiusa dal server"
	case strings.Contains(msg, "EOF"):
		return "connessione chiusa dal server"
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(msg, "timeout"):
		return "timeout"
	}
	return strings.TrimPrefix(msg, "tls: ")
}
