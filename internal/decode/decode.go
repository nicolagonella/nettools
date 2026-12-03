// Package decode parses PEM / base64-DER material pasted by the user:
// X.509 certificates (and chains), CSRs, CRLs, public and private keys.
//
// Private keys are only described by type and size: no key material, and
// nothing derived from it, is ever returned.
package decode

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// MaxBlocks bounds the number of PEM blocks decoded from one input.
const MaxBlocks = 50

// Result is the outcome of decoding one input.
type Result struct {
	Blocks []Block `json:"blocks"`
}

// Block is one decoded object. Kind is one of certificate, csr, crl,
// public_key, private_key or unknown; exactly one of the pointer fields
// matching Kind is set, unless Error is.
type Block struct {
	Kind    string   `json:"kind"`
	PEMType string   `json:"pem_type,omitempty"`
	Cert    *Cert    `json:"cert,omitempty"`
	CSR     *CSR     `json:"csr,omitempty"`
	CRL     *CRL     `json:"crl,omitempty"`
	Key     *KeyInfo `json:"key,omitempty"`
	Error   string   `json:"error,omitempty"`

	x509 *x509.Certificate
}

type KeyInfo struct {
	Type  string `json:"type"`
	Bits  int    `json:"bits,omitempty"`
	Curve string `json:"curve,omitempty"`
	// SPKISHA256 is the SHA-256 of the SubjectPublicKeyInfo (TLSA 1 1 1,
	// pinning). Only for public keys, never for private ones.
	SPKISHA256 string `json:"spki_sha256,omitempty"`
	Encrypted  bool   `json:"encrypted,omitempty"`
}

type SANs struct {
	DNS   []string `json:"dns,omitempty"`
	IP    []string `json:"ip,omitempty"`
	Email []string `json:"email,omitempty"`
	URI   []string `json:"uri,omitempty"`
}

type Cert struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	Serial       string    `json:"serial"`
	Version      int       `json:"version"`
	NotBefore    time.Time `json:"not_before"`
	NotAfter     time.Time `json:"not_after"`
	DaysLeft     int       `json:"days_left"`
	Expired      bool      `json:"expired"`
	NotYetValid  bool      `json:"not_yet_valid"`
	SANs         SANs      `json:"sans"`
	Key          KeyInfo   `json:"key"`
	SigAlg       string    `json:"signature_algorithm"`
	KeyUsage     []string  `json:"key_usage,omitempty"`
	ExtKeyUsage  []string  `json:"ext_key_usage,omitempty"`
	BasicConstr  bool      `json:"basic_constraints"`
	IsCA         bool      `json:"is_ca"`
	MaxPathLen   *int      `json:"max_path_len,omitempty"`
	SKI          string    `json:"ski,omitempty"`
	AKI          string    `json:"aki,omitempty"`
	OCSP         []string  `json:"ocsp,omitempty"`
	IssuingURL   []string  `json:"issuing_cert_url,omitempty"`
	CRL          []string  `json:"crl,omitempty"`
	Policies     []string  `json:"policies,omitempty"`
	SHA256       string    `json:"sha256"`
	SHA1         string    `json:"sha1"`
	SelfSigned   bool      `json:"self_signed"`
	SignedByNext *bool     `json:"signed_by_next,omitempty"`
	ChainError   string    `json:"chain_error,omitempty"`
}

type CSR struct {
	Subject  string  `json:"subject"`
	SANs     SANs    `json:"sans"`
	Key      KeyInfo `json:"key"`
	SigAlg   string  `json:"signature_algorithm"`
	SigValid bool    `json:"signature_valid"`
	SigError string  `json:"signature_error,omitempty"`
}

type CRL struct {
	Issuer     string    `json:"issuer"`
	Number     string    `json:"number,omitempty"`
	ThisUpdate time.Time `json:"this_update"`
	NextUpdate time.Time `json:"next_update,omitzero"`
	Revoked    int       `json:"revoked"`
	SigAlg     string    `json:"signature_algorithm"`
}

// Decode parses every PEM block of input, or the whole input as base64 DER
// when it contains no PEM block. now is used for validity computations.
func Decode(input string, now time.Time) (*Result, error) {
	data := []byte(strings.TrimSpace(input))
	if len(data) == 0 {
		return nil, errors.New("nessun dato da decodificare")
	}
	res := &Result{Blocks: []Block{}}
	rest := data
	for len(res.Blocks) < MaxBlocks {
		var p *pem.Block
		p, rest = pem.Decode(rest)
		if p == nil {
			break
		}
		res.Blocks = append(res.Blocks, decodePEM(p, now))
	}
	if len(res.Blocks) == 0 {
		if bytes.Contains(data, []byte("-----BEGIN")) {
			return nil, errors.New("blocco PEM non valido (contenuto base64 danneggiato o riga END mancante)")
		}
		der, err := decodeBase64(data)
		if err != nil {
			return nil, errors.New("formato non riconosciuto: incollare un blocco PEM (-----BEGIN …) o un DER in base64")
		}
		b := decodeDER(der, now)
		if b.Kind == "unknown" {
			return nil, errors.New("il DER non è un certificato, una CSR, una CRL o una chiave riconosciuti")
		}
		res.Blocks = append(res.Blocks, b)
	}
	linkChain(res.Blocks)
	return res, nil
}

func decodeBase64(data []byte) ([]byte, error) {
	s := strings.Join(strings.Fields(string(data)), "")
	s = strings.TrimRight(s, "=")
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawURLEncoding.DecodeString(s)
}

func decodePEM(p *pem.Block, now time.Time) Block {
	b := Block{PEMType: p.Type}
	var err error
	switch p.Type {
	case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
		b.Kind = "certificate"
		b.Cert, b.x509, err = parseCert(p.Bytes, now)
	case "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST":
		b.Kind = "csr"
		b.CSR, err = parseCSR(p.Bytes)
	case "X509 CRL":
		b.Kind = "crl"
		b.CRL, err = parseCRL(p.Bytes)
	case "PUBLIC KEY":
		b.Kind = "public_key"
		b.Key, err = parsePublicKey(p.Bytes)
	case "RSA PUBLIC KEY":
		b.Kind = "public_key"
		var k *rsa.PublicKey
		if k, err = x509.ParsePKCS1PublicKey(p.Bytes); err == nil {
			b.Key = &KeyInfo{Type: "RSA", Bits: k.N.BitLen()}
		}
	case "ENCRYPTED PRIVATE KEY":
		b.Kind = "private_key"
		b.Key = &KeyInfo{Type: "sconosciuto (cifrata PKCS#8)", Encrypted: true}
	case "OPENSSH PRIVATE KEY":
		b.Kind = "private_key"
		b.Key = &KeyInfo{Type: "OpenSSH (formato non analizzato)"}
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
		b.Kind = "private_key"
		if p.Headers["Proc-Type"] != "" {
			// Legacy OpenSSL encryption (Proc-Type: 4,ENCRYPTED).
			b.Key = &KeyInfo{Type: strings.TrimSuffix(p.Type, " PRIVATE KEY"), Encrypted: true}
			break
		}
		b.Key, err = parsePrivateKey(p.Bytes)
	default:
		b.Kind = "unknown"
		err = fmt.Errorf("tipo PEM %q non supportato", p.Type)
	}
	if err != nil {
		b.Error = errMsg(b.Kind, err)
	}
	return b
}

// decodeDER guesses the type of a raw DER blob.
func decodeDER(der []byte, now time.Time) Block {
	if c, x, err := parseCert(der, now); err == nil {
		return Block{Kind: "certificate", Cert: c, x509: x}
	}
	if c, err := parseCSR(der); err == nil {
		return Block{Kind: "csr", CSR: c}
	}
	if c, err := parseCRL(der); err == nil {
		return Block{Kind: "crl", CRL: c}
	}
	if k, err := parsePublicKey(der); err == nil {
		return Block{Kind: "public_key", Key: k}
	}
	if k, err := parsePrivateKey(der); err == nil {
		return Block{Kind: "private_key", Key: k}
	}
	return Block{Kind: "unknown"}
}

// errMsg never includes input bytes: Go's x509/asn1 errors only describe
// the structure, but for private keys we use a fixed message anyway.
func errMsg(kind string, err error) string {
	if kind == "private_key" {
		return "chiave privata non riconosciuta o danneggiata"
	}
	return err.Error()
}

func parseCert(der []byte, now time.Time) (*Cert, *x509.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, err
	}
	s1 := sha1.Sum(c.Raw)
	s256 := sha256.Sum256(c.Raw)
	out := &Cert{
		Subject:     c.Subject.String(),
		Issuer:      c.Issuer.String(),
		Serial:      colonHex(c.SerialNumber.Bytes()),
		Version:     c.Version,
		NotBefore:   c.NotBefore.UTC(),
		NotAfter:    c.NotAfter.UTC(),
		DaysLeft:    int(math.Floor(c.NotAfter.Sub(now).Hours() / 24)),
		Expired:     now.After(c.NotAfter),
		NotYetValid: now.Before(c.NotBefore),
		SANs:        sans(c.DNSNames, c.IPAddresses, c.EmailAddresses, c.URIs),
		Key:         keyInfo(c.PublicKey),
		SigAlg:      c.SignatureAlgorithm.String(),
		KeyUsage:    keyUsage(c.KeyUsage),
		ExtKeyUsage: extKeyUsage(c.ExtKeyUsage, c.UnknownExtKeyUsage),
		BasicConstr: c.BasicConstraintsValid,
		IsCA:        c.IsCA,
		SKI:         colonHex(c.SubjectKeyId),
		AKI:         colonHex(c.AuthorityKeyId),
		OCSP:        c.OCSPServer,
		IssuingURL:  c.IssuingCertificateURL,
		CRL:         c.CRLDistributionPoints,
		SHA256:      colonHex(s256[:]),
		SHA1:        colonHex(s1[:]),
	}
	out.Key.SPKISHA256 = spkiHash(c.RawSubjectPublicKeyInfo)
	if c.BasicConstraintsValid && c.IsCA && (c.MaxPathLen > 0 || c.MaxPathLenZero) {
		n := c.MaxPathLen
		out.MaxPathLen = &n
	}
	for _, p := range c.Policies {
		out.Policies = append(out.Policies, policyName(p.String()))
	}
	if len(out.Policies) == 0 {
		for _, p := range c.PolicyIdentifiers {
			out.Policies = append(out.Policies, policyName(p.String()))
		}
	}
	// CheckSignature (not CheckSignatureFrom) so that self-signed leaves
	// without CA basic constraints are recognised too.
	if bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil {
		out.SelfSigned = true
	}
	return out, c, nil
}

// linkChain checks, for consecutive certificates, whether each one is
// signed by the next (the usual server chain order: leaf first).
func linkChain(blocks []Block) {
	var certs []*Block
	for i := range blocks {
		if blocks[i].x509 != nil {
			certs = append(certs, &blocks[i])
		}
	}
	for i := 0; i+1 < len(certs); i++ {
		child, parent := certs[i].x509, certs[i+1].x509
		ok := false
		if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
			certs[i].Cert.ChainError = "l'issuer non corrisponde al subject del certificato successivo"
		} else if err := child.CheckSignatureFrom(parent); err != nil {
			certs[i].Cert.ChainError = "firma non verificata con il certificato successivo: " + err.Error()
		} else {
			ok = true
		}
		certs[i].Cert.SignedByNext = &ok
	}
}
