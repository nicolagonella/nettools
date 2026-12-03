package tlscheck

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"strumentiweb/internal/netguard"
	"strumentiweb/internal/report"
)

type certSpec struct {
	cn        string
	names     []string
	ca        bool
	notBefore time.Time
	notAfter  time.Time
	rsaBits   int // 0 = ECDSA P-256
}

type issued struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func mkCert(t *testing.T, sp certSpec, parent *issued) *issued {
	t.Helper()
	var key crypto.Signer
	var err error
	if sp.rsaBits > 0 {
		key, err = rsa.GenerateKey(rand.Reader, sp.rsaBits)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	if sp.notBefore.IsZero() {
		sp.notBefore = time.Now().Add(-time.Hour)
	}
	if sp.notAfter.IsZero() {
		sp.notAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: sp.cn},
		DNSNames:              sp.names,
		NotBefore:             sp.notBefore,
		NotAfter:              sp.notAfter,
		BasicConstraintsValid: true,
		IsCA:                  sp.ca,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if sp.ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = nil
	}
	signer, parentCert := key, tmpl
	if parent != nil {
		signer, parentCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{cert: c, key: key}
}

type pki struct {
	root, inter *issued
	pool        *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	root := mkCert(t, certSpec{cn: "Test Root", ca: true, notAfter: time.Now().Add(10 * 365 * 24 * time.Hour)}, nil)
	inter := mkCert(t, certSpec{cn: "Test Intermediate", ca: true, notAfter: time.Now().Add(5 * 365 * 24 * time.Hour)}, root)
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	return &pki{root: root, inter: inter, pool: pool}
}

func tlsCert(leaf *issued, chain ...*issued) tls.Certificate {
	tc := tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key, Leaf: leaf.cert}
	for _, c := range chain {
		tc.Certificate = append(tc.Certificate, c.cert.Raw)
	}
	return tc
}

// serve starts a TLS listener on 127.0.0.1; pre, if set, runs the plaintext
// STARTTLS dialogue on each connection before the handshake.
func serve(t *testing.T, cfg *tls.Config, pre func(net.Conn) bool) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if pre != nil && !pre(c) {
					return
				}
				tc := tls.Server(c, cfg)
				if tc.Handshake() == nil {
					_, _ = io.Copy(io.Discard, tc)
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func checker(p *pki) *Checker {
	var d net.Dialer
	return &Checker{Dial: d.DialContext, Roots: p.pool, ProbeTimeout: 5 * time.Second, EHLOName: "test.example"}
}

func run(t *testing.T, c *Checker, host string, port int, starttls string) *Report {
	t.Helper()
	rep, err := c.Check(context.Background(), Target{Host: host, IP: netip.MustParseAddr("127.0.0.1"), Port: port, StartTLS: starttls})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func sec(t *testing.T, r *Report, id string) *report.Section {
	t.Helper()
	for _, s := range r.Sections {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("section %s missing", id)
	return nil
}

func has(s *report.Section, st report.Status, sub string) bool {
	for _, f := range s.Findings {
		if f.Status == st && strings.Contains(f.Message, sub) {
			return true
		}
	}
	return false
}

func dump(s *report.Section) string {
	var b strings.Builder
	for _, f := range s.Findings {
		b.WriteString(string(f.Status) + ": " + f.Message + "\n")
	}
	return b.String()
}

func TestValidChain(t *testing.T) {
	p := newPKI(t)
	leaf := mkCert(t, certSpec{cn: "www.test.example", names: []string{"www.test.example"}}, p.inter)
	port := serve(t, &tls.Config{Certificates: []tls.Certificate{tlsCert(leaf, p.inter)}, NextProtos: []string{"h2"}}, nil)
	rep := run(t, checker(p), "www.test.example", port, "none")

	cs := sec(t, rep, "cert")
	if cs.Status != report.StatusOK {
		t.Errorf("cert status %s\n%s", cs.Status, dump(cs))
	}
	d := cs.Details.(*CertDetails)
	if len(d.Chain) != 2 || len(d.Verified) != 3 {
		t.Errorf("chain %d verified %d", len(d.Chain), len(d.Verified))
	}
	ps := sec(t, rep, "protocols")
	rows := ps.Details.([]ProtocolResult)
	got := ""
	for _, r := range rows {
		if r.Supported != nil && *r.Supported {
			got += r.Version + ";"
		}
	}
	if got != "TLS 1.2;TLS 1.3;" {
		t.Errorf("supported = %q\n%s", got, dump(ps))
	}
	if ps.Status != report.StatusOK {
		t.Errorf("protocols status %s\n%s", ps.Status, dump(ps))
	}
	ex := sec(t, rep, "extra")
	if !has(ex, report.StatusOK, "h2") {
		t.Errorf("ALPN h2 not reported\n%s", dump(ex))
	}
}

func TestOldVersionsAndWrongName(t *testing.T) {
	p := newPKI(t)
	leaf := mkCert(t, certSpec{cn: "a.test.example", names: []string{"a.test.example"}}, p.inter)
	port := serve(t, &tls.Config{Certificates: []tls.Certificate{tlsCert(leaf, p.inter)}, MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS12}, nil)
	rep := run(t, checker(p), "b.test.example", port, "none")
	ps := sec(t, rep, "protocols")
	if !has(ps, report.StatusWarn, "TLS 1.0 abilitato") || !has(ps, report.StatusInfo, "TLS 1.3 non supportato") {
		t.Errorf("findings:\n%s", dump(ps))
	}
	if !has(sec(t, rep, "cert"), report.StatusFail, "non corrisponde") {
		t.Errorf("name mismatch not reported\n%s", dump(sec(t, rep, "cert")))
	}
}

func TestSelfSignedAndExpiring(t *testing.T) {
	p := newPKI(t)
	self := mkCert(t, certSpec{cn: "self.example", names: []string{"self.example"}, notAfter: time.Now().Add(10 * 24 * time.Hour), rsaBits: 1024}, nil)
	port := serve(t, &tls.Config{Certificates: []tls.Certificate{tlsCert(self)}}, nil)
	cs := sec(t, run(t, checker(p), "self.example", port, "none"), "cert")
	for _, want := range []struct {
		st  report.Status
		sub string
	}{{report.StatusFail, "autofirmato"}, {report.StatusWarn, "scade tra"}, {report.StatusWarn, "1024 bit"}} {
		if !has(cs, want.st, want.sub) {
			t.Errorf("missing %s %q in\n%s", want.st, want.sub, dump(cs))
		}
	}
}

func TestExpiredAndMissingIntermediate(t *testing.T) {
	p := newPKI(t)
	leaf := mkCert(t, certSpec{cn: "x.example", names: []string{"x.example"}, notBefore: time.Now().Add(-60 * 24 * time.Hour), notAfter: time.Now().Add(-24 * time.Hour)}, p.inter)
	port := serve(t, &tls.Config{Certificates: []tls.Certificate{tlsCert(leaf)}}, nil)
	cs := sec(t, run(t, checker(p), "x.example", port, "none"), "cert")
	if !has(cs, report.StatusFail, "scaduto") {
		t.Errorf("expiry not reported\n%s", dump(cs))
	}

	leaf2 := mkCert(t, certSpec{cn: "y.example", names: []string{"y.example"}}, p.inter)
	port2 := serve(t, &tls.Config{Certificates: []tls.Certificate{tlsCert(leaf2)}}, nil)
	cs2 := sec(t, run(t, checker(p), "y.example", port2, "none"), "cert")
	if !has(cs2, report.StatusFail, "solo il certificato finale") {
		t.Errorf("missing intermediate not reported\n%s", dump(cs2))
	}

	// Wrong order: root before intermediate.
	port3 := serve(t, &tls.Config{Certificates: []tls.Certificate{tlsCert(leaf2, p.root, p.inter)}}, nil)
	cs3 := sec(t, run(t, checker(p), "y.example", port3, "none"), "cert")
	if !has(cs3, report.StatusWarn, "non è in ordine") {
		t.Errorf("chain order not reported\n%s", dump(cs3))
	}
}

func TestSTARTTLSSMTP(t *testing.T) {
	p := newPKI(t)
	leaf := mkCert(t, certSpec{cn: "mx.example", names: []string{"mx.example"}}, p.inter)
	pre := func(c net.Conn) bool {
		r := bufio.NewReader(c)
		_, _ = io.WriteString(c, "220-mx.example ESMTP\r\n220 ready\r\n")
		if l, _ := r.ReadString('\n'); !strings.HasPrefix(l, "EHLO test.example") {
			return false
		}
		_, _ = io.WriteString(c, "250-mx.example\r\n250-PIPELINING\r\n250 STARTTLS\r\n")
		if l, _ := r.ReadString('\n'); !strings.HasPrefix(l, "STARTTLS") {
			return false
		}
		_, _ = io.WriteString(c, "220 go ahead\r\n")
		return true
	}
	port := serve(t, &tls.Config{Certificates: []tls.Certificate{tlsCert(leaf, p.inter)}}, pre)
	rep := run(t, checker(p), "mx.example", port, "smtp")
	if cs := sec(t, rep, "cert"); cs.Status != report.StatusOK {
		t.Errorf("cert status %s\n%s", cs.Status, dump(cs))
	}
	if AutoStartTLS(587) != "smtp" || AutoStartTLS(143) != "imap" || AutoStartTLS(443) != "none" {
		t.Error("AutoStartTLS")
	}
}

func TestSTARTTLSMissing(t *testing.T) {
	p := newPKI(t)
	pre := func(c net.Conn) bool {
		r := bufio.NewReader(c)
		_, _ = io.WriteString(c, "* OK IMAP ready\r\n")
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(c, "a1 BAD unknown command\r\n")
		return false
	}
	port := serve(t, &tls.Config{}, pre)
	_, err := checker(p).Check(context.Background(), Target{Host: "imap.example", IP: netip.MustParseAddr("127.0.0.1"), Port: port, StartTLS: "imap"})
	if err == nil || !strings.Contains(err.Error(), "STARTTLS rifiutato") {
		t.Fatalf("err = %v", err)
	}
}

func TestNetguardRefusesLoopback(t *testing.T) {
	p := newPKI(t)
	leaf := mkCert(t, certSpec{cn: "z.example", names: []string{"z.example"}}, p.inter)
	port := serve(t, &tls.Config{Certificates: []tls.Certificate{tlsCert(leaf, p.inter)}}, nil)
	c := checker(p)
	c.Dial = netguard.Dialer(time.Second).DialContext
	_, err := c.Check(context.Background(), Target{Host: "z.example", IP: netip.MustParseAddr("127.0.0.1"), Port: port, StartTLS: "none"})
	if err == nil || !strings.Contains(err.Error(), netguard.ErrBlocked.Error()) {
		t.Fatalf("expected netguard refusal, got %v", err)
	}
}
