package mailcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"net/textproto"
	"strings"
	"sync"
	"time"

	"strumentiweb/internal/netguard"
)

const (
	smtpMaxHosts = 5
	smtpTimeout  = 30 * time.Second
)

type SMTPProbe struct {
	Host         string     `json:"host"`
	IP           string     `json:"ip"`
	Banner       string     `json:"banner,omitempty"`
	StartTLS     bool       `json:"starttls"`
	TLSVersion   string     `json:"tls_version,omitempty"`
	Cipher       string     `json:"cipher,omitempty"`
	CertSubject  string     `json:"cert_subject,omitempty"`
	CertIssuer   string     `json:"cert_issuer,omitempty"`
	CertNames    []string   `json:"cert_names,omitempty"`
	CertNotAfter *time.Time `json:"cert_not_after,omitempty"`
	CertError    string     `json:"cert_error,omitempty"`
	Error        string     `json:"error,omitempty"`
	ElapsedMs    int64      `json:"elapsed_ms"`

	oldTLS bool
}

// checkSMTP connects to port 25 of up to smtpMaxHosts MX hosts (one address
// each, IPv4 preferred), reads the banner, sends EHLO, upgrades with STARTTLS
// and verifies the certificate against the MX host name.
func (c *Checker) checkSMTP(ctx context.Context, mx []MXHost) *Section {
	s := newSection("smtp", "SMTP / STARTTLS")
	var probes []SMTPProbe
	for _, h := range mx {
		if len(probes) == smtpMaxHosts {
			break
		}
		if ip := pickIP(h.Addrs); ip != "" {
			probes = append(probes, SMTPProbe{Host: trimDot(h.Host), IP: ip})
		}
	}
	if len(probes) == 0 {
		s.Add(StatusWarn, "Nessun MX con un indirizzo pubblico da testare")
		return s
	}
	if c.Dial == nil {
		s.Add(StatusWarn, "Dialer non configurato")
		return s
	}

	var wg sync.WaitGroup
	for i := range probes {
		wg.Go(func() { c.probeSMTP(ctx, &probes[i]) })
	}
	wg.Wait()

	soon := time.Now().Add(14 * 24 * time.Hour)
	for _, p := range probes {
		switch {
		case p.Error != "":
			s.Add(StatusFail, "%s (%s): %s", p.Host, p.IP, p.Error)
		case !p.StartTLS:
			s.Add(StatusFail, "%s non offre STARTTLS: la posta in arrivo viaggia in chiaro", p.Host)
		case p.CertError != "":
			s.Add(StatusWarn, "%s: certificato non valido (%s). Con MTA-STS in enforce la consegna fallirebbe", p.Host, p.CertError)
		case p.oldTLS:
			s.Add(StatusWarn, "%s: negoziato %s, obsoleto", p.Host, p.TLSVersion)
		case p.CertNotAfter != nil && p.CertNotAfter.Before(soon):
			s.Add(StatusWarn, "%s: il certificato scade il %s", p.Host, p.CertNotAfter.Format("02/01/2006"))
		default:
			s.Add(StatusOK, "%s: STARTTLS %s, certificato valido fino al %s", p.Host, p.TLSVersion, p.CertNotAfter.Format("02/01/2006"))
		}
	}
	s.Details = probes
	return s
}

func pickIP(addrs []IPInfo) string {
	var v6 string
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a.IP)
		if err != nil || !netguard.IsPublic(ip) {
			continue
		}
		if ip.Is4() {
			return a.IP
		}
		if v6 == "" {
			v6 = a.IP
		}
	}
	return v6
}

func (c *Checker) probeSMTP(ctx context.Context, p *SMTPProbe) {
	start := time.Now()
	defer func() { p.ElapsedMs = time.Since(start).Milliseconds() }()
	ctx, cancel := context.WithTimeout(ctx, smtpTimeout)
	defer cancel()

	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(p.IP, "25"))
	if err != nil {
		p.Error = "connessione alla porta 25: " + err.Error()
		return
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}

	tp := textproto.NewConn(conn)
	_, banner, err := tp.ReadResponse(220)
	if err != nil {
		p.Error = "banner: " + err.Error()
		return
	}
	p.Banner = banner
	if err := tp.PrintfLine("EHLO %s", c.EHLOName); err != nil {
		p.Error = err.Error()
		return
	}
	_, ext, err := tp.ReadResponse(250)
	if err != nil {
		p.Error = "EHLO: " + err.Error()
		return
	}
	for _, line := range strings.Split(ext, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.EqualFold(f[0], "STARTTLS") {
			p.StartTLS = true
		}
	}
	if !p.StartTLS {
		_ = tp.PrintfLine("QUIT")
		return
	}
	if err := tp.PrintfLine("STARTTLS"); err != nil {
		p.Error = err.Error()
		return
	}
	if _, _, err := tp.ReadResponse(220); err != nil {
		p.Error = "STARTTLS: " + err.Error()
		return
	}

	// Verification is done by hand below so that an invalid certificate is
	// reported instead of aborting the handshake.
	tc := tls.Client(conn, &tls.Config{
		ServerName:         p.Host,
		InsecureSkipVerify: true, //nolint:gosec // verified manually below
		MinVersion:         tls.VersionTLS10,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		p.Error = "handshake TLS: " + err.Error()
		return
	}
	st := tc.ConnectionState()
	p.TLSVersion = tls.VersionName(st.Version)
	p.Cipher = tls.CipherSuiteName(st.CipherSuite)
	p.oldTLS = st.Version < tls.VersionTLS12
	if len(st.PeerCertificates) == 0 {
		p.CertError = "nessun certificato"
	} else {
		leaf := st.PeerCertificates[0]
		p.CertSubject = leaf.Subject.CommonName
		p.CertIssuer = strings.TrimSpace(leaf.Issuer.CommonName + " " + strings.Join(leaf.Issuer.Organization, " "))
		p.CertNames = leaf.DNSNames
		na := leaf.NotAfter
		p.CertNotAfter = &na
		inter := x509.NewCertPool()
		for _, ct := range st.PeerCertificates[1:] {
			inter.AddCert(ct)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: p.Host, Intermediates: inter}); err != nil {
			p.CertError = certErrorText(err)
		}
	}
	_ = textproto.NewConn(tc).PrintfLine("QUIT")
}

func certErrorText(err error) string {
	var hn x509.HostnameError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &hn):
		return "il nome host non corrisponde al certificato"
	case errors.As(err, &ua):
		return "emesso da un'autorità non riconosciuta o autofirmato"
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		return "scaduto o non ancora valido"
	}
	return err.Error()
}
