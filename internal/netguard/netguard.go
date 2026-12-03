// Package netguard provides dialers and HTTP clients that refuse to connect
// to private, loopback and reserved addresses. The service runs inside the
// LAN (Proxmox), so every outbound connection towards a user-supplied target
// (SMTP probes, MTA-STS policy fetch, future port/TLS checks) MUST go through
// here to avoid SSRF into the internal network.
//
// The check runs in the dialer's Control hook, i.e. on the resolved IP that is
// actually being connected to, so DNS rebinding cannot bypass it.
package netguard

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

var ErrBlocked = errors.New("destinazione non consentita (indirizzo privato o riservato)")

var blocked = mustPrefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
	"::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "2001:db8::/32",
	"fc00::/7", "fe80::/10", "ff00::/8",
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// IsPublic reports whether ip is a globally routable unicast address.
func IsPublic(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

func control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !IsPublic(ap.Addr()) {
		return fmt.Errorf("%w: %s", ErrBlocked, ap.Addr())
	}
	return nil
}

// Dialer returns a net.Dialer that only connects to public addresses.
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: control}
}

// HTTPClient returns a client that only connects to public addresses, ignores
// proxies and does not follow redirects (MTA-STS forbids them). Callers that
// need redirects follow them by hand or use HTTPClientRedirects.
func HTTPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext:           Dialer(timeout).DialContext,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   2 * timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// HTTPClientRedirects is like HTTPClient but follows up to max redirects,
// only towards https URLs. Every hop is still checked by the dialer.
func HTTPClientRedirects(timeout time.Duration, max int) *http.Client {
	c := HTTPClient(timeout)
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= max {
			return fmt.Errorf("troppi redirect (%d)", len(via))
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("redirect verso %s non consentito", req.URL.Scheme)
		}
		return nil
	}
	return c
}
