package httpcheck

import (
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"strumentiweb/internal/netguard"
	"strumentiweb/internal/report"
)

func plain() *Checker {
	var d net.Dialer
	return &Checker{Dial: d.DialContext, Timeout: 5 * time.Second}
}

func check(t *testing.T, c *Checker, raw string) *Report {
	t.Helper()
	u, err := NormalizeURL(raw)
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.Check(context.Background(), u)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func sec(r *Report, id string) *report.Section {
	for _, s := range r.Sections {
		if s.ID == id {
			return s
		}
	}
	return nil
}

func has(s *report.Section, st report.Status, sub string) bool {
	if s == nil {
		return false
	}
	for _, f := range s.Findings {
		if f.Status == st && strings.Contains(f.Message, sub) {
			return true
		}
	}
	return false
}

func dump(r *Report) string {
	var b strings.Builder
	for _, s := range r.Sections {
		for _, f := range s.Findings {
			b.WriteString(s.ID + " " + string(f.Status) + ": " + f.Message + "\n")
		}
	}
	return b.String()
}

func TestNormalizeURL(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":              "https://example.com/",
		"HTTP://example.com/x?y=1": "http://example.com/x?y=1",
		"https://example.com#frag": "https://example.com/",
	} {
		u, err := NormalizeURL(in)
		if err != nil || u.String() != want {
			t.Errorf("%s → %v %v, want %s", in, u, err, want)
		}
	}
	for _, bad := range []string{"", "ftp://example.com", "https://user:pw@example.com", "http://"} {
		if _, err := NormalizeURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRedirectsAndHeaders(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/a", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "sess", Value: "1", HttpOnly: true})
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Server", "Apache/2.4.41 (Ubuntu)")
		h.Set("X-Powered-By", "PHP/7.4")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "max-age=60")
		_, _ = w.Write([]byte(strings.Repeat("x", 300<<10)))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	r := check(t, plain(), srv.URL)
	if len(r.Hops) != 3 || r.Status != 200 || !strings.HasSuffix(r.FinalURL, "/final") {
		t.Fatalf("hops %+v final %s", r.Hops, r.FinalURL)
	}
	if r.Hops[0].RemoteIP != "127.0.0.1" || r.Hops[0].Proto != "HTTP/1.1" {
		t.Errorf("hop0 %+v", r.Hops[0])
	}
	if r.BodyBytes != maxBody || !r.BodyCut {
		t.Errorf("body %d cut %v", r.BodyBytes, r.BodyCut)
	}
	for _, w := range []struct {
		id  string
		st  report.Status
		sub string
	}{
		{"redirects", report.StatusInfo, "2 redirect"},
		{"redirects", report.StatusWarn, "Nessun redirect da HTTP a HTTPS"},
		{"security", report.StatusInfo, "HSTS non applicabile"},
		{"security", report.StatusWarn, "'unsafe-inline'"},
		{"security", report.StatusOK, "nosniff"},
		{"security", report.StatusWarn, "clickjacking"},
		{"leak", report.StatusWarn, "Apache/2.4.41"},
		{"leak", report.StatusWarn, "X-Powered-By"},
		{"cookies", report.StatusWarn, "Senza flag Secure: sess"},
		{"cache", report.StatusInfo, "Cache-Control: max-age=60"},
	} {
		if !has(sec(r, w.id), w.st, w.sub) {
			t.Errorf("missing %s %s %q\n%s", w.id, w.st, w.sub, dump(r))
		}
	}
}

func TestLoopAndTooMany(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/l1", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/l2", http.StatusFound) })
	mux.HandleFunc("/l2", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/l1", http.StatusFound) })
	n := 0
	mux.HandleFunc("/many/", func(w http.ResponseWriter, r *http.Request) {
		n++
		http.Redirect(w, r, "/many/"+strings.Repeat("x", n), http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	r := check(t, plain(), srv.URL+"/l1")
	if !has(sec(r, "redirects"), report.StatusFail, "circolare") {
		t.Errorf("loop not detected\n%s", dump(r))
	}
	r = check(t, plain(), srv.URL+"/many/")
	if !has(sec(r, "redirects"), report.StatusFail, "Troppi redirect") || len(r.Hops) != MaxRedirects+1 {
		t.Errorf("too many not detected (%d hops)\n%s", len(r.Hops), dump(r))
	}
}

func TestHTTPSAndUpgrade(t *testing.T) {
	tsrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/down" {
			http.Redirect(w, r, "http://"+r.Host+"/", http.StatusFound) // wrong port, irrelevant
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		w.Header().Set("Alt-Svc", `h3=":443"; ma=86400`)
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		http.SetCookie(w, &http.Cookie{Name: "id", Value: "1", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}))
	tsrv.EnableHTTP2 = true
	tsrv.StartTLS()
	defer tsrv.Close()

	// Untrusted certificate: reported, then fetched anyway.
	r := check(t, plain(), tsrv.URL)
	if r.TLSError == "" || !r.InsecureTLS || !has(sec(r, "tls"), report.StatusFail, "Certificato non valido") || r.Status != 200 {
		t.Fatalf("tls error not handled: %+v\n%s", r, dump(r))
	}

	c := plain()
	c.RootCAs = x509.NewCertPool()
	c.RootCAs.AddCert(tsrv.Certificate())
	r = check(t, c, tsrv.URL)
	if r.TLSError != "" || sec(r, "tls") != nil {
		t.Fatalf("unexpected tls error %s", r.TLSError)
	}
	for _, w := range []struct {
		id  string
		st  report.Status
		sub string
	}{
		{"security", report.StatusOK, "HSTS attivo, max-age 730 giorni"},
		{"security", report.StatusOK, "frame-ancestors"},
		{"protocol", report.StatusOK, "HTTP/2 negoziato"},
		{"protocol", report.StatusOK, "HTTP/3 annunciato"},
		{"cookies", report.StatusOK, "Tutti i cookie"},
	} {
		if !has(sec(r, w.id), w.st, w.sub) {
			t.Errorf("missing %s %s %q\n%s", w.id, w.st, w.sub, dump(r))
		}
	}

	// http → https upgrade.
	hsrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, tsrv.URL+"/", http.StatusMovedPermanently)
	}))
	defer hsrv.Close()
	r = check(t, c, hsrv.URL)
	if !has(sec(r, "redirects"), report.StatusOK, "HTTP reindirizza a HTTPS (301)") {
		t.Errorf("upgrade not detected\n%s", dump(r))
	}

	// https → http downgrade.
	r = check(t, c, tsrv.URL+"/down")
	if !has(sec(r, "redirects"), report.StatusWarn, "Downgrade") {
		t.Errorf("downgrade not detected\n%s", dump(r))
	}
}

func TestNetguardRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	c := &Checker{Dial: netguard.Dialer(time.Second).DialContext}
	u, _ := NormalizeURL(srv.URL)
	_, err := c.Check(context.Background(), u)
	if err == nil || !strings.Contains(err.Error(), netguard.ErrBlocked.Error()) {
		t.Fatalf("expected netguard refusal, got %v", err)
	}
}
