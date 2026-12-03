package web

import (
	"fmt"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// rateLimiter is a per-client token bucket: one token every `every`, at most
// `burst` saved up. The server uses burst 1: one form submission per client
// every RateEvery, so the outgoing IP is not banned by DNSBLs, whois servers
// or MX hosts. A page action must therefore be a single API request (the DNS
// "Confronta resolver" is server=compare, not 5 calls).
type rateLimiter struct {
	every time.Duration
	burst float64
	now   func() time.Time

	mu        sync.Mutex
	buckets   map[netip.Prefix]*bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newRateLimiter(every time.Duration, burst int) *rateLimiter {
	if burst < 1 {
		burst = 1
	}
	return &rateLimiter{every: every, burst: float64(burst), now: time.Now, buckets: map[netip.Prefix]*bucket{}}
}

// allow takes a token for key; if none is left it returns the wait until the next one.
func (l *rateLimiter) allow(key netip.Prefix) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.sweep(now)
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	b.tokens = math.Min(l.burst, b.tokens+float64(now.Sub(b.last))/float64(l.every))
	b.last = now
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) * float64(l.every))
}

// sweep drops, at most once a minute, the buckets that are full again.
func (l *rateLimiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < time.Minute {
		return
	}
	l.lastSweep = now
	full := time.Duration(l.burst * float64(l.every))
	for k, b := range l.buckets {
		if now.Sub(b.last) > full {
			delete(l.buckets, k)
		}
	}
}

// clientKey identifies the client: the Cf-Connecting-IP set by Cloudflare
// when the request comes through the tunnel, otherwise the TCP peer (as in
// handleMyIP). IPv6 clients are grouped by /64, which they usually own whole.
func clientKey(r *http.Request) netip.Prefix {
	ip, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("Cf-Connecting-Ip")))
	if err != nil {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip, _ = netip.ParseAddr(host)
	}
	ip = ip.Unmap()
	bits := ip.BitLen()
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits)
	return p
}

// Endpoints that never leave the server: not limited. /api/myip also runs by
// itself when its page opens.
var rateExempt = map[string]bool{"/api/decode": true, "/api/myip": true}

// limitAPI applies the limiter to /api/ only: pages and static files are free.
func (l *rateLimiter) limitAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && !rateExempt[r.URL.Path] {
			if ok, wait := l.allow(clientKey(r)); !ok {
				secs := int(math.Ceil(wait.Seconds()))
				w.Header().Set("Retry-After", strconv.Itoa(secs))
				writeError(w, http.StatusTooManyRequests, fmt.Sprintf("Troppe richieste: riprova tra %d secondi.", secs))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
