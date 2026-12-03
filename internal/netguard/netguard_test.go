package netguard

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestIsPublic(t *testing.T) {
	for ip, want := range map[string]bool{
		"8.8.8.8": true, "2a00:1450:4001::1": true,
		"10.1.2.3": false, "172.20.0.1": false, "192.168.1.10": false, "127.0.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "224.0.0.1": false,
		"::1": false, "fe80::1": false, "fd00::1": false, "::ffff:192.168.1.1": false,
	} {
		if got := IsPublic(netip.MustParseAddr(ip)); got != want {
			t.Errorf("IsPublic(%s) = %v, want %v", ip, got, want)
		}
	}
}

func TestDialerBlocksPrivate(t *testing.T) {
	_, err := Dialer(time.Second).DialContext(context.Background(), "tcp", "127.0.0.1:25")
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("expected ErrBlocked, got %v", err)
	}
}
