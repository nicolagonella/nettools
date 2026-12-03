package tlscheck

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"strumentiweb/internal/report"
)

type CertInfo struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	SANs       []string  `json:"sans,omitempty"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Key        string    `json:"key"`
	SigAlg     string    `json:"sig_alg"`
	Serial     string    `json:"serial"`
	SHA256     string    `json:"sha256"`
	SelfSigned bool      `json:"self_signed,omitempty"`
	CA         bool      `json:"ca,omitempty"`
}

type CertDetails struct {
	Leaf     CertInfo   `json:"leaf"`
	DaysLeft int        `json:"days_left"`
	Chain    []CertInfo `json:"chain"`              // as presented by the server
	Verified []string   `json:"verified,omitempty"` // subjects of the verified path, leaf first
	Error    string     `json:"verify_error,omitempty"`
}

func certInfo(c *x509.Certificate) CertInfo {
	sum := sha256.Sum256(c.Raw)
	ci := CertInfo{
		Subject:    c.Subject.String(),
		Issuer:     c.Issuer.String(),
		NotBefore:  c.NotBefore,
		NotAfter:   c.NotAfter,
		Key:        keyDesc(c),
		SigAlg:     c.SignatureAlgorithm.String(),
		Serial:     strings.ToUpper(c.SerialNumber.Text(16)),
		SHA256:     strings.ToUpper(hex.EncodeToString(sum[:])),
		SelfSigned: selfSigned(c),
		CA:         c.IsCA,
	}
	ci.SANs = append(ci.SANs, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		ci.SANs = append(ci.SANs, ip.String())
	}
	return ci
}

func keyDesc(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d bit", k.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", k.Curve.Params().Name)
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func rsaBits(c *x509.Certificate) int {
	if k, ok := c.PublicKey.(*rsa.PublicKey); ok {
		return k.N.BitLen()
	}
	return 0
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) &&
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func weakSig(a x509.SignatureAlgorithm) bool {
	switch a {
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1, x509.MD5WithRSA, x509.MD2WithRSA:
		return true
	}
	return false
}

// certSection analyses the chain presented in st. byIP is true when the user
// gave an IP address, so no SNI was sent and a name mismatch is expected.
func (c *Checker) certSection(st tls.ConnectionState, host string, byIP bool) *report.Section {
	s := report.New("cert", "Certificato")
	chain := st.PeerCertificates
	if len(chain) == 0 {
		s.Add(report.StatusFail, "Il server non ha presentato alcun certificato")
		return s
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	leaf := chain[0]
	d := &CertDetails{Leaf: certInfo(leaf), DaysLeft: int(leaf.NotAfter.Sub(now).Hours() / 24)}
	for _, ct := range chain {
		d.Chain = append(d.Chain, certInfo(ct))
	}
	s.Details = d

	// Validity period.
	switch {
	case now.After(leaf.NotAfter):
		s.Add(report.StatusFail, "Certificato scaduto il %s", leaf.NotAfter.Format("02/01/2006"))
	case now.Before(leaf.NotBefore):
		s.Add(report.StatusFail, "Certificato non ancora valido (dal %s)", leaf.NotBefore.Format("02/01/2006"))
	case leaf.NotAfter.Sub(now) < 30*24*time.Hour:
		s.Add(report.StatusWarn, "Il certificato scade tra %d giorni (%s)", d.DaysLeft, leaf.NotAfter.Format("02/01/2006"))
	default:
		s.Add(report.StatusOK, "Valido fino al %s (%d giorni)", leaf.NotAfter.Format("02/01/2006"), d.DaysLeft)
	}

	// Host name.
	if err := leaf.VerifyHostname(host); err != nil {
		if byIP {
			s.Add(report.StatusWarn, "Il certificato non contiene l'indirizzo %s (normale se il server si raggiunge per nome)", host)
		} else {
			s.Add(report.StatusFail, "Il nome %s non corrisponde al certificato", host)
		}
	} else {
		s.Add(report.StatusOK, "Il nome %s corrisponde al certificato", host)
	}

	// Chain of trust, built from the system roots and the intermediates
	// presented by the server (no AIA fetching, like most clients).
	inter := x509.NewCertPool()
	for _, ct := range chain[1:] {
		inter.AddCert(ct)
	}
	paths, err := leaf.Verify(x509.VerifyOptions{
		Roots:         c.Roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	switch {
	case err == nil:
		for _, ct := range paths[0] {
			d.Verified = append(d.Verified, ct.Subject.String())
		}
		s.Add(report.StatusOK, "Catena di certificazione valida fino a una radice attendibile (%s)", paths[0][len(paths[0])-1].Subject.CommonName)
	case selfSigned(leaf):
		d.Error = err.Error()
		s.Add(report.StatusFail, "Certificato autofirmato: non è attendibile per i client")
	case errors.As(err, &ua):
		d.Error = err.Error()
		if len(chain) == 1 {
			s.Add(report.StatusFail, "Emesso da un'autorità non riconosciuta: il server invia solo il certificato finale, probabilmente manca il certificato intermedio")
		} else {
			s.Add(report.StatusFail, "Emesso da un'autorità non riconosciuta: manca un certificato intermedio nella catena oppure la CA è privata")
		}
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		d.Error = err.Error()
		if ci.Cert != leaf {
			s.Add(report.StatusFail, "Un certificato della catena (%s) è scaduto o non ancora valido", ci.Cert.Subject.CommonName)
		} else {
			s.Add(report.StatusFail, "Catena non verificabile: certificato scaduto o non ancora valido")
		}
	default:
		d.Error = err.Error()
		s.Add(report.StatusFail, "Catena non valida: %s", err.Error())
	}

	// Chain order: each certificate should be issued by the next one.
	ordered := true
	for i := 0; i+1 < len(chain); i++ {
		if !bytes.Equal(chain[i].RawIssuer, chain[i+1].RawSubject) {
			ordered = false
		}
	}
	if !ordered {
		s.Add(report.StatusWarn, "La catena inviata non è in ordine o contiene certificati estranei")
	}
	if len(chain) > 1 && selfSigned(chain[len(chain)-1]) {
		s.Add(report.StatusInfo, "Il server invia anche il certificato radice (superfluo)")
	}

	// Key and signature strength (the root's own signature does not matter).
	for i, ct := range chain {
		who := "del certificato"
		if i > 0 {
			who = "dell'intermedio " + ct.Subject.CommonName
		}
		if b := rsaBits(ct); b > 0 && b < 2048 {
			s.Add(report.StatusWarn, "Chiave RSA %s di soli %d bit (minimo 2048)", who, b)
		}
		if weakSig(ct.SignatureAlgorithm) && !selfSigned(ct) {
			s.Add(report.StatusFail, "Firma %s con algoritmo debole (%s)", who, ct.SignatureAlgorithm)
		}
	}
	return s
}
