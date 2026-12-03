package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func utilServer() http.Handler {
	return (&Server{Log: slog.New(slog.DiscardHandler)}).Handler()
}

func TestDecodeHandler(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "t.example"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(240 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]string{"pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))})

	rec := httptest.NewRecorder()
	utilServer().ServeHTTP(rec, httptest.NewRequest("POST", "/api/decode", strings.NewReader(string(body))))
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var res struct {
		Blocks []struct {
			Kind string `json:"kind"`
			Cert struct {
				Subject    string `json:"subject"`
				DaysLeft   int    `json:"days_left"`
				SelfSigned bool   `json:"self_signed"`
			} `json:"cert"`
		} `json:"blocks"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Blocks) != 1 || res.Blocks[0].Kind != "certificate" || res.Blocks[0].Cert.Subject != "CN=t.example" ||
		!res.Blocks[0].Cert.SelfSigned || res.Blocks[0].Cert.DaysLeft != 9 {
		t.Errorf("unexpected result: %s", rec.Body)
	}

	for _, bad := range []string{`{"pem": "nonsense"}`, `not json`, `{"pem": ""}`} {
		rec := httptest.NewRecorder()
		utilServer().ServeHTTP(rec, httptest.NewRequest("POST", "/api/decode", strings.NewReader(bad)))
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("%s: status %d body %s", bad, rec.Code, rec.Body)
		}
	}
}

type myIPResult struct {
	IP         string `json:"ip"`
	Source     string `json:"source"`
	Version    string `json:"version"`
	Private    bool   `json:"private"`
	Cloudflare bool   `json:"cloudflare"`
	Country    string `json:"country"`
	Headers    []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"headers"`
}

func getMyIP(t *testing.T, remote string, hdr map[string]string) myIPResult {
	t.Helper()
	req := httptest.NewRequest("GET", "/api/myip", nil)
	req.RemoteAddr = remote
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	utilServer().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var r myIPResult
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestMyIPDirect(t *testing.T) {
	r := getMyIP(t, "192.168.22.50:51234", map[string]string{
		"User-Agent": "test", "Cookie": "a=b", "Authorization": "Bearer x", "Proxy-Authorization": "y",
		"Cf-Access-Jwt-Assertion": "jwt",
	})
	if r.IP != "192.168.22.50" || r.Source != "diretto" || r.Version != "IPv4" || !r.Private || r.Cloudflare {
		t.Errorf("got %+v", r)
	}
	names := []string{}
	for _, h := range r.Headers {
		names = append(names, h.Name)
	}
	if strings.Join(names, ",") != "User-Agent" {
		t.Errorf("headers = %v", names)
	}

	r = getMyIP(t, "[::ffff:10.1.2.3]:80", nil)
	if r.IP != "10.1.2.3" || r.Version != "IPv4" {
		t.Errorf("mapped v4: %+v", r)
	}
	r = getMyIP(t, "[2001:db8::5]:443", nil)
	if r.IP != "2001:db8::5" || r.Version != "IPv6" {
		t.Errorf("v6: %+v", r)
	}
}

func TestMyIPCloudflare(t *testing.T) {
	r := getMyIP(t, "127.0.0.1:40000", map[string]string{
		"Cf-Connecting-Ip": "203.0.113.9", "Cf-Ipcountry": "IT", "X-Forwarded-For": "203.0.113.9",
	})
	if r.IP != "203.0.113.9" || r.Source != "cloudflare" || !r.Cloudflare || r.Country != "IT" || r.Private {
		t.Errorf("got %+v", r)
	}
	// An invalid header value is ignored.
	r = getMyIP(t, "127.0.0.1:40000", map[string]string{"Cf-Connecting-Ip": "bogus"})
	if r.IP != "127.0.0.1" || r.Cloudflare || !r.Private {
		t.Errorf("bogus header: %+v", r)
	}
}
