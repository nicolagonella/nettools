package portcheck

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"strumentiweb/internal/netguard"
	"strumentiweb/internal/report"
)

func listen(t *testing.T, banner string) int {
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
			if banner != "" {
				_, _ = c.Write([]byte(banner))
			}
			time.Sleep(200 * time.Millisecond)
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func closedPort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts("443, 22,80-82;22")
	if err != nil || len(got) != 5 || got[0] != 22 || got[4] != 443 {
		t.Fatalf("got %v %v", got, err)
	}
	if p, _ := ParsePorts(""); len(p) != len(DefaultPorts) {
		t.Error("default list")
	}
	for _, bad := range []string{"0", "65536", "abc", "10-5", "1-100", "1-20,100-120"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSanitize(t *testing.T) {
	mysql := append([]byte{0x4a, 0, 0, 0, 0x0a}, []byte("8.0.36\x00\x08\x00\x00\x00abc")...)
	if got := Sanitize(mysql); got != "J·8.0.36·abc" {
		t.Errorf("mysql: %q", got)
	}
	if got := Sanitize([]byte("220-a\r\n220 b\r\n")); got != "220-a | 220 b" {
		t.Errorf("smtp: %q", got)
	}
	if got := Sanitize([]byte{0x16, 3, 1, 'a', 'b', 0, 9}); got != "(dati binari, 7 byte)" {
		t.Errorf("binary: %q", got)
	}
	if got := Sanitize([]byte(strings.Repeat("a", 300))); len([]rune(got)) != 201 {
		t.Errorf("len %d", len(got))
	}
}

func TestScan(t *testing.T) {
	ssh := listen(t, "SSH-2.0-OpenSSH_9.6\r\n")
	silent := listen(t, "")
	closed := closedPort(t)
	const filtered = 9 // the fake dialer below never answers on this port
	var d net.Dialer
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":9") {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return d.DialContext(ctx, network, addr)
	}
	c := &Checker{Dial: dial, Timeout: 300 * time.Millisecond, BannerTimeout: 300 * time.Millisecond}
	rep := c.Scan(context.Background(), "test", netip.MustParseAddr("127.0.0.1"), []int{ssh, silent, closed, filtered})
	want := map[int]string{ssh: "open", silent: "open", closed: "closed", filtered: "filtered"}
	for _, r := range rep.Results {
		if r.State != want[r.Port] {
			t.Errorf("port %d: %s (%s), want %s", r.Port, r.State, r.Error, want[r.Port])
		}
	}
	if rep.Results[0].Banner != "SSH-2.0-OpenSSH_9.6" || rep.Results[1].Banner != "" {
		t.Errorf("banners %q %q", rep.Results[0].Banner, rep.Results[1].Banner)
	}
}

func TestRisky(t *testing.T) {
	s := summarize([]Result{{Port: 3389, Service: "RDP", State: "open", Risky: true}, {Port: 443, State: "open"}})
	if s.Status != report.StatusWarn || !strings.Contains(s.Findings[2].Message, "non va esposto") {
		t.Errorf("%+v", s.Findings)
	}
}

func TestNetguardRefusesLoopback(t *testing.T) {
	port := listen(t, "hello")
	c := &Checker{Dial: netguard.Dialer(time.Second).DialContext}
	rep := c.Scan(context.Background(), "localhost", netip.MustParseAddr("127.0.0.1"), []int{port})
	if rep.Results[0].State != "blocked" || rep.Sections[0].Status != report.StatusFail {
		t.Fatalf("got %+v", rep.Results[0])
	}
}
