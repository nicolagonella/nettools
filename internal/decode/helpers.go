package decode

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"strings"
)

func parseCSR(der []byte) (*CSR, error) {
	c, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	out := &CSR{
		Subject: c.Subject.String(),
		SANs:    sans(c.DNSNames, c.IPAddresses, c.EmailAddresses, c.URIs),
		Key:     keyInfo(c.PublicKey),
		SigAlg:  c.SignatureAlgorithm.String(),
	}
	out.Key.SPKISHA256 = spkiHash(c.RawSubjectPublicKeyInfo)
	if err := c.CheckSignature(); err != nil {
		out.SigError = err.Error()
	} else {
		out.SigValid = true
	}
	return out, nil
}

func parseCRL(der []byte) (*CRL, error) {
	c, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, err
	}
	out := &CRL{
		Issuer:     c.Issuer.String(),
		ThisUpdate: c.ThisUpdate.UTC(),
		NextUpdate: c.NextUpdate.UTC(),
		Revoked:    len(c.RevokedCertificateEntries),
		SigAlg:     c.SignatureAlgorithm.String(),
	}
	if c.Number != nil {
		out.Number = c.Number.String()
	}
	return out, nil
}

func parsePublicKey(der []byte) (*KeyInfo, error) {
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ki := keyInfo(k)
	ki.SPKISHA256 = spkiHash(der)
	return &ki, nil
}

// parsePrivateKey returns only the type and size of the key.
func parsePrivateKey(der []byte) (*KeyInfo, error) {
	var signer any
	var err error
	if signer, err = x509.ParsePKCS8PrivateKey(der); err != nil {
		if signer, err = x509.ParsePKCS1PrivateKey(der); err != nil {
			if signer, err = x509.ParseECPrivateKey(der); err != nil {
				return nil, err
			}
		}
	}
	var pub any
	switch k := signer.(type) {
	case crypto.Signer:
		pub = k.Public()
	case *ecdh.PrivateKey:
		pub = k.PublicKey()
	}
	ki := keyInfo(pub)
	return &ki, nil
}

func keyInfo(pub any) KeyInfo {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return KeyInfo{Type: "RSA", Bits: k.N.BitLen()}
	case *ecdsa.PublicKey:
		p := k.Curve.Params()
		return KeyInfo{Type: "ECDSA", Bits: p.BitSize, Curve: p.Name}
	case ed25519.PublicKey:
		return KeyInfo{Type: "Ed25519", Bits: 256}
	case *ecdh.PublicKey:
		return KeyInfo{Type: "ECDH", Curve: fmt.Sprint(k.Curve())}
	}
	return KeyInfo{Type: "sconosciuto"}
}

func spkiHash(spki []byte) string {
	if len(spki) == 0 {
		return ""
	}
	h := sha256.Sum256(spki)
	return base64.StdEncoding.EncodeToString(h[:])
}

func sans(dns []string, ips []net.IP, emails []string, uris []*url.URL) SANs {
	s := SANs{DNS: dns, Email: emails}
	for _, ip := range ips {
		s.IP = append(s.IP, ip.String())
	}
	for _, u := range uris {
		s.URI = append(s.URI, u.String())
	}
	return s
}

var keyUsageNames = []struct {
	bit  x509.KeyUsage
	name string
}{
	{x509.KeyUsageDigitalSignature, "Digital Signature"},
	{x509.KeyUsageContentCommitment, "Content Commitment"},
	{x509.KeyUsageKeyEncipherment, "Key Encipherment"},
	{x509.KeyUsageDataEncipherment, "Data Encipherment"},
	{x509.KeyUsageKeyAgreement, "Key Agreement"},
	{x509.KeyUsageCertSign, "Certificate Sign"},
	{x509.KeyUsageCRLSign, "CRL Sign"},
	{x509.KeyUsageEncipherOnly, "Encipher Only"},
	{x509.KeyUsageDecipherOnly, "Decipher Only"},
}

func keyUsage(ku x509.KeyUsage) []string {
	var out []string
	for _, k := range keyUsageNames {
		if ku&k.bit != 0 {
			out = append(out, k.name)
		}
	}
	return out
}

var extKeyUsageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                        "Any",
	x509.ExtKeyUsageServerAuth:                 "TLS Web Server Authentication",
	x509.ExtKeyUsageClientAuth:                 "TLS Web Client Authentication",
	x509.ExtKeyUsageCodeSigning:                "Code Signing",
	x509.ExtKeyUsageEmailProtection:            "E-mail Protection",
	x509.ExtKeyUsageIPSECEndSystem:             "IPSec End System",
	x509.ExtKeyUsageIPSECTunnel:                "IPSec Tunnel",
	x509.ExtKeyUsageIPSECUser:                  "IPSec User",
	x509.ExtKeyUsageTimeStamping:               "Time Stamping",
	x509.ExtKeyUsageOCSPSigning:                "OCSP Signing",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto: "Microsoft Server Gated Crypto",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:  "Netscape Server Gated Crypto",
}

func extKeyUsage(eku []x509.ExtKeyUsage, unknown []asn1.ObjectIdentifier) []string {
	var out []string
	for _, e := range eku {
		if n, ok := extKeyUsageNames[e]; ok {
			out = append(out, n)
		} else {
			out = append(out, "sconosciuto")
		}
	}
	for _, o := range unknown {
		out = append(out, o.String())
	}
	return out
}

var policyNames = map[string]string{
	"2.23.140.1.1":            "EV",
	"2.23.140.1.2.1":          "DV (domain validated)",
	"2.23.140.1.2.2":          "OV (organization validated)",
	"2.23.140.1.2.3":          "IV (individual validated)",
	"2.5.29.32.0":             "anyPolicy",
	"1.3.6.1.4.1.44947.1.1.1": "ISRG Domain Validated",
}

func policyName(oid string) string {
	if n, ok := policyNames[oid]; ok {
		return oid + " (" + n + ")"
	}
	return oid
}

// colonHex formats bytes as upper-case hex pairs separated by colons.
func colonHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	h := strings.ToUpper(hex.EncodeToString(b))
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}
