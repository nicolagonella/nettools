package decode

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

type issued struct {
	cert *x509.Certificate
	der  []byte
	key  any
}

func mustCert(t *testing.T, tmpl *x509.Certificate, parent *issued, key any) *issued {
	t.Helper()
	pub := key.(crypto.Signer).Public()
	p, pk := tmpl, key
	if parent != nil {
		p, pk = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p, pub, pk)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{c, der, key}
}

func pemOf(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// chain builds root (ECDSA P-384) -> intermediate (ECDSA P-256) -> leaf (RSA 2048).
func chain(t *testing.T) (root, inter, leaf *issued) {
	t.Helper()
	rk, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lk, _ := rsa.GenerateKey(rand.Reader, 2048)
	root = mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"},
		NotBefore: now.AddDate(-5, 0, 0), NotAfter: now.AddDate(10, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rk)
	inter = mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Test Intermediate"},
		NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(3, 0, 0),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
		OCSPServer: []string{"http://ocsp.example.test"},
	}, root, ik)
	leaf = mustCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(0x0abcdef), Subject: pkix.Name{CommonName: "www.example.test"},
		NotBefore: now.AddDate(0, -1, 0), NotAfter: now.Add(30*24*time.Hour + time.Hour),
		DNSNames: []string{"www.example.test", "example.test"}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")},
		EmailAddresses:    []string{"admin@example.test"},
		KeyUsage:          x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:       []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PolicyIdentifiers: nil, CRLDistributionPoints: []string{"http://crl.example.test/i.crl"},
	}, inter, lk)
	return
}

func TestChain(t *testing.T) {
	root, inter, leaf := chain(t)
	res, err := Decode(pemOf("CERTIFICATE", leaf.der)+pemOf("CERTIFICATE", inter.der)+pemOf("CERTIFICATE", root.der), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Blocks) != 3 {
		t.Fatalf("blocks = %d", len(res.Blocks))
	}
	l := res.Blocks[0].Cert
	if l.Subject != "CN=www.example.test" || l.Issuer != "CN=Test Intermediate" {
		t.Errorf("subject/issuer = %q / %q", l.Subject, l.Issuer)
	}
	if l.Serial != "AB:CD:EF" {
		t.Errorf("serial = %q", l.Serial)
	}
	if l.DaysLeft != 30 || l.Expired || l.NotYetValid {
		t.Errorf("days left = %d expired=%v", l.DaysLeft, l.Expired)
	}
	if l.Key.Type != "RSA" || l.Key.Bits != 2048 {
		t.Errorf("key = %+v", l.Key)
	}
	if strings.Join(l.SANs.DNS, ",") != "www.example.test,example.test" || l.SANs.IP[0] != "192.0.2.1" || l.SANs.Email[0] != "admin@example.test" {
		t.Errorf("sans = %+v", l.SANs)
	}
	if strings.Join(l.KeyUsage, ",") != "Digital Signature,Key Encipherment" || l.ExtKeyUsage[0] != "TLS Web Server Authentication" {
		t.Errorf("usage = %v %v", l.KeyUsage, l.ExtKeyUsage)
	}
	if l.IsCA || l.SelfSigned || len(l.CRL) != 1 {
		t.Errorf("leaf flags: ca=%v self=%v crl=%v", l.IsCA, l.SelfSigned, l.CRL)
	}
	if len(l.SHA256) != 32*3-1 || len(l.SHA1) != 20*3-1 {
		t.Errorf("fingerprints %q %q", l.SHA256, l.SHA1)
	}
	for i, want := range []bool{true, true} {
		c := res.Blocks[i].Cert
		if c.SignedByNext == nil || *c.SignedByNext != want {
			t.Errorf("cert %d signed_by_next = %v (%s)", i, c.SignedByNext, c.ChainError)
		}
	}
	i := res.Blocks[1].Cert
	if !i.IsCA || i.MaxPathLen == nil || *i.MaxPathLen != 0 || i.Key.Curve != "P-256" || i.OCSP[0] != "http://ocsp.example.test" {
		t.Errorf("intermediate = %+v", i)
	}
	r := res.Blocks[2].Cert
	if !r.SelfSigned || r.SignedByNext != nil || r.Key.Bits != 384 || r.MaxPathLen != nil {
		t.Errorf("root = %+v", r)
	}
}

func TestBrokenChain(t *testing.T) {
	root, _, leaf := chain(t)
	res, err := Decode(pemOf("CERTIFICATE", leaf.der)+pemOf("CERTIFICATE", root.der), now)
	if err != nil {
		t.Fatal(err)
	}
	c := res.Blocks[0].Cert
	if c.SignedByNext == nil || *c.SignedByNext || c.ChainError == "" {
		t.Errorf("leaf followed by root should not chain: %+v", c)
	}
}

func TestExpired(t *testing.T) {
	_, _, leaf := chain(t)
	res, err := Decode(pemOf("CERTIFICATE", leaf.der), now.AddDate(0, 2, 0))
	if err != nil {
		t.Fatal(err)
	}
	if c := res.Blocks[0].Cert; !c.Expired || c.DaysLeft >= 0 {
		t.Errorf("expired=%v days=%d", c.Expired, c.DaysLeft)
	}
}

func TestBase64DER(t *testing.T) {
	_, inter, _ := chain(t)
	b64 := base64.StdEncoding.EncodeToString(inter.der)
	// Wrapped on several lines, as often pasted.
	wrapped := b64[:40] + "\n" + b64[40:100] + "\r\n  " + b64[100:]
	res, err := Decode(wrapped, now)
	if err != nil {
		t.Fatal(err)
	}
	if res.Blocks[0].Kind != "certificate" || res.Blocks[0].Cert.Subject != "CN=Test Intermediate" {
		t.Errorf("got %+v", res.Blocks[0])
	}
}

func TestCSR(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "mail.example.test", Organization: []string{"Acme"}}, DNSNames: []string{"mail.example.test"},
	}, k)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Decode(pemOf("CERTIFICATE REQUEST", der), now)
	if err != nil {
		t.Fatal(err)
	}
	c := res.Blocks[0].CSR
	if c == nil || !c.SigValid || c.Key.Type != "ECDSA" || c.SANs.DNS[0] != "mail.example.test" || c.Subject != "CN=mail.example.test,O=Acme" {
		t.Fatalf("csr = %+v", c)
	}
	// Tamper with the signature.
	der[len(der)-3] ^= 0xff
	res, err = Decode(pemOf("CERTIFICATE REQUEST", der), now)
	if err != nil {
		t.Fatal(err)
	}
	if b := res.Blocks[0]; b.CSR != nil && b.CSR.SigValid {
		t.Errorf("tampered CSR reported valid")
	}
}

func TestKeys(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	ek, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edk, _ := ed25519.GenerateKey(rand.Reader)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(edk)
	ecDER, _ := x509.MarshalECPrivateKey(ek)
	spki, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)

	cases := []struct {
		pem, kind, typ string
		bits           int
	}{
		{pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk)), "private_key", "RSA", 2048},
		{pemOf("EC PRIVATE KEY", ecDER), "private_key", "ECDSA", 384},
		{pemOf("PRIVATE KEY", pkcs8), "private_key", "Ed25519", 256},
		{pemOf("PUBLIC KEY", spki), "public_key", "RSA", 2048},
		{pemOf("RSA PUBLIC KEY", x509.MarshalPKCS1PublicKey(&rk.PublicKey)), "public_key", "RSA", 2048},
	}
	for _, c := range cases {
		res, err := Decode(c.pem, now)
		if err != nil {
			t.Fatal(err)
		}
		b := res.Blocks[0]
		if b.Kind != c.kind || b.Key == nil || b.Key.Type != c.typ || b.Key.Bits != c.bits {
			t.Errorf("%s: got %+v %+v", c.typ, b, b.Key)
		}
		if c.kind == "private_key" {
			// Nothing but type and size may come back.
			js, _ := json.Marshal(res)
			if b.Key.SPKISHA256 != "" || len(js) > 200 {
				t.Errorf("private key output too rich: %s", js)
			}
		}
	}
}

func TestEncryptedKey(t *testing.T) {
	res, err := Decode("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIBvTBXBgkqhkiG9w0BBQ0wSjApBgkqhkiG9w0BBQwwHAQI\n-----END ENCRYPTED PRIVATE KEY-----\n", now)
	if err != nil {
		t.Fatal(err)
	}
	if k := res.Blocks[0].Key; k == nil || !k.Encrypted {
		t.Errorf("got %+v", res.Blocks[0])
	}
}

func TestCRL(t *testing.T) {
	root, _, _ := chain(t)
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(7), ThisUpdate: now, NextUpdate: now.AddDate(0, 0, 7),
		RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(5), RevocationTime: now}},
	}, root.cert, root.key.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Decode(pemOf("X509 CRL", der), now)
	if err != nil {
		t.Fatal(err)
	}
	c := res.Blocks[0].CRL
	if c == nil || c.Revoked != 1 || c.Number != "7" || c.Issuer != "CN=Test Root" {
		t.Errorf("crl = %+v", c)
	}
}

func TestErrors(t *testing.T) {
	for _, in := range []string{"", "   ", "ciao mondo!", "aGVsbG8gd29ybGQ=", "-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----"} {
		if _, err := Decode(in, now); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
	// A well-formed PEM block with garbage inside is a per-block error.
	res, err := Decode(pemOf("CERTIFICATE", []byte("not a cert")), now)
	if err != nil || res.Blocks[0].Error == "" {
		t.Errorf("garbage cert: %v %+v", err, res)
	}
	res, err = Decode(pemOf("FOO", []byte("x")), now)
	if err != nil || res.Blocks[0].Kind != "unknown" || res.Blocks[0].Error == "" {
		t.Errorf("unknown type: %v %+v", err, res)
	}
}

func TestMaxBlocks(t *testing.T) {
	_, _, leaf := chain(t)
	res, err := Decode(strings.Repeat(pemOf("CERTIFICATE", leaf.der), MaxBlocks+5), now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Blocks) != MaxBlocks {
		t.Errorf("blocks = %d", len(res.Blocks))
	}
}
