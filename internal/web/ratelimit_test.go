package web

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestRateLimiterBucket(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newRateLimiter(3*time.Second, 2)
	l.now = func() time.Time { return now }
	a := netip.MustParsePrefix("203.0.113.1/32")
	b := netip.MustParsePrefix("203.0.113.2/32")

	for i := range 2 {
		if ok, _ := l.allow(a); !ok {
			t.Fatalf("richiesta %d della riserva rifiutata", i+1)
		}
	}
	ok, wait := l.allow(a)
	if ok || wait != 3*time.Second {
		t.Fatalf("terza richiesta: ok=%v wait=%v, attesi false 3s", ok, wait)
	}
	if ok, _ := l.allow(b); !ok {
		t.Fatal("un altro client non deve essere limitato")
	}
	now = now.Add(2 * time.Second)
	if ok, wait := l.allow(a); ok || wait != time.Second {
		t.Fatalf("dopo 2s: ok=%v wait=%v, attesi false 1s", ok, wait)
	}
	now = now.Add(time.Second)
	if ok, _ := l.allow(a); !ok {
		t.Fatal("dopo 3s deve passare")
	}
	if ok, _ := l.allow(a); ok {
		t.Fatal("subito dopo deve essere rifiutata")
	}

	now = now.Add(time.Hour)
	l.allow(b)
	if _, found := l.buckets[a]; found {
		t.Fatal("i bucket pieni vanno eliminati")
	}
}

func TestClientKey(t *testing.T) {
	cases := []struct{ remote, cf, want string }{
		{"192.168.22.2:5000", "198.51.100.7", "198.51.100.7/32"},
		{"192.168.22.50:5000", "", "192.168.22.50/32"},
		{"192.168.22.50:5000", "non-un-ip", "192.168.22.50/32"},
		{"192.168.22.2:5000", "2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		{"[::ffff:192.0.2.9]:5000", "", "192.0.2.9/32"},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/api/dns", nil)
		r.RemoteAddr = c.remote
		if c.cf != "" {
			r.Header.Set("Cf-Connecting-Ip", c.cf)
		}
		if got := clientKey(r).String(); got != c.want {
			t.Errorf("%s + %q: %s, atteso %s", c.remote, c.cf, got, c.want)
		}
	}
}

func TestRateLimitOnlyAPI(t *testing.T) {
	h := (&Server{Log: slog.New(slog.DiscardHandler), RateEvery: time.Minute}).Handler()
	get := func(path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		return rec
	}
	for range 3 {
		if rec := get("/style.css"); rec.Code != http.StatusOK {
			t.Fatalf("file statico: %d", rec.Code)
		}
	}
	for range 3 {
		if rec := get("/api/myip"); rec.Code != http.StatusOK {
			t.Fatalf("/api/myip è esente: %d", rec.Code)
		}
	}
	// Empty name: 400 from the handler, but the request still counts.
	if rec := get("/api/dns?name="); rec.Code != http.StatusBadRequest {
		t.Fatalf("prima chiamata API: %d", rec.Code)
	}
	rec := get("/api/dns?name=example.com")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("seconda chiamata API: %d, Retry-After %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}
