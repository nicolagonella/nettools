package zonecheck

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"

	"strumentiweb/internal/netguard"
)

const queryTimeout = 4 * time.Second

// maxAXFRRecords stops a successful transfer early: proving that it is open
// is enough, there is no need to download a huge zone.
const maxAXFRRecords = 5000

func checkPublic(server string) error {
	ap, err := netip.ParseAddrPort(server)
	if err != nil {
		return err
	}
	if !netguard.IsPublic(ap.Addr()) {
		return fmt.Errorf("%w: %s", netguard.ErrBlocked, ap.Addr())
	}
	return nil
}

// Exchange sends m directly to server (ip:port) over UDP, retrying over TCP
// when the answer is truncated. Only public addresses are allowed.
func Exchange(ctx context.Context, server string, m *dns.Msg) (*dns.Msg, time.Duration, error) {
	if err := checkPublic(server); err != nil {
		return nil, 0, err
	}
	cl := &dns.Client{Net: "udp", Timeout: queryTimeout, Dialer: netguard.Dialer(queryTimeout)}
	resp, rtt, err := cl.ExchangeContext(ctx, m, server)
	if err == nil && resp.Truncated {
		cl.Net = "tcp"
		resp, rtt, err = cl.ExchangeContext(ctx, m, server)
	}
	return resp, rtt, err
}

// AXFR tries a zone transfer from server (ip:port). A nil error means the
// server started sending the zone; the count is capped at maxAXFRRecords.
func AXFR(ctx context.Context, server, zone string) (int, error) {
	if err := checkPublic(server); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := netguard.Dialer(queryTimeout).DialContext(ctx, "tcp", server)
	if err != nil {
		return 0, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	t := &dns.Transfer{Conn: &dns.Conn{Conn: conn}, ReadTimeout: queryTimeout, WriteTimeout: queryTimeout}
	m := new(dns.Msg)
	m.SetAxfr(dns.Fqdn(zone))
	ch, err := t.In(m, server)
	if err != nil {
		_ = conn.Close()
		return 0, err
	}
	// Closing the connection makes the reader goroutine fail; drain the
	// channel so it can exit.
	defer func() {
		_ = conn.Close()
		for range ch {
		}
	}()
	n, started := 0, false
	for env := range ch {
		if env.Error != nil {
			if started {
				return n, nil
			}
			return 0, env.Error
		}
		started = true
		n += len(env.RR)
		if n >= maxAXFRRecords {
			break
		}
	}
	if !started {
		return 0, fmt.Errorf("nessuna risposta")
	}
	return n, nil
}

// HaveIPv6 reports whether this host has an IPv6 route (a UDP "connect"
// sends no packet but fails without a route).
func HaveIPv6() bool {
	c, err := net.Dial("udp6", "[2001:4860:4860::8888]:53")
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
