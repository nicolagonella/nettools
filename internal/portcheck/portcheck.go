// Package portcheck runs a small TCP connect scan against one address and
// grabs the banner of open ports. Connections go through the injected Dial
// function (netguard in production).
package portcheck

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"strumentiweb/internal/netguard"
	"strumentiweb/internal/report"
)

const MaxPorts = 32

var DefaultPorts = []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017}

var services = map[int]string{
	20: "ftp-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
	111: "rpcbind", 135: "MS RPC", 139: "NetBIOS", 143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB",
	465: "SMTPS", 587: "Submission", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1433: "MS SQL",
	1521: "Oracle", 2049: "NFS", 3306: "MySQL", 3389: "RDP", 5222: "XMPP", 5432: "PostgreSQL",
	5900: "VNC", 6379: "Redis", 8006: "Proxmox", 8080: "HTTP alt", 8443: "HTTPS alt", 9200: "Elasticsearch",
	11211: "Memcached", 27017: "MongoDB",
}

// risky are services that normally should not be reachable from the Internet.
var risky = map[int]bool{23: true, 445: true, 3389: true, 3306: true, 5432: true, 6379: true, 9200: true, 27017: true, 1433: true, 5900: true, 111: true, 135: true, 139: true, 2049: true, 11211: true, 8006: true}

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type Checker struct {
	Dial          DialFunc
	Timeout       time.Duration // per port (default 3s)
	BannerTimeout time.Duration // default 1.5s
	Concurrency   int           // default 16
}

type Result struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
	State   string `json:"state"` // open, closed, filtered, blocked, error
	Banner  string `json:"banner,omitempty"`
	Ms      int64  `json:"ms"`
	Risky   bool   `json:"risky,omitempty"`
	Error   string `json:"error,omitempty"`
}

type Report struct {
	Host       string            `json:"host"`
	IP         string            `json:"ip"`
	DurationMs int64             `json:"duration_ms"`
	Results    []Result          `json:"results"`
	Sections   []*report.Section `json:"sections"`
}

// ParsePorts parses "22,80,8000-8010"; empty means DefaultPorts.
func ParsePorts(s string) ([]int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return DefaultPorts, nil
	}
	set := map[int]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		lo, hi, isRange := strings.Cut(f, "-")
		a, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = parsePort(hi); err != nil {
				return nil, err
			}
			if b < a {
				return nil, fmt.Errorf("intervallo non valido: %s", f)
			}
			if b-a >= MaxPorts {
				return nil, fmt.Errorf("massimo %d porte", MaxPorts)
			}
		}
		for p := a; p <= b; p++ {
			set[p] = true
		}
		if len(set) > MaxPorts {
			return nil, fmt.Errorf("massimo %d porte", MaxPorts)
		}
	}
	out := make([]int, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("porta non valida: %q", s)
	}
	return n, nil
}

// Scan connects to every port of ip concurrently.
func (c *Checker) Scan(ctx context.Context, host string, ip netip.Addr, ports []int) *Report {
	start := time.Now()
	conc := c.Concurrency
	if conc <= 0 {
		conc = 16
	}
	rep := &Report{Host: host, IP: ip.String(), Results: make([]Result, len(ports))}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			rep.Results[i] = c.scanPort(ctx, ip, p)
		})
	}
	wg.Wait()
	rep.DurationMs = time.Since(start).Milliseconds()
	rep.Sections = []*report.Section{summarize(rep.Results)}
	return rep
}

func (c *Checker) scanPort(ctx context.Context, ip netip.Addr, port int) Result {
	r := Result{Port: port, Service: services[port]}
	to, bto := c.Timeout, c.BannerTimeout
	if to == 0 {
		to = 3 * time.Second
	}
	if bto == 0 {
		bto = 1500 * time.Millisecond
	}
	start := time.Now()
	dctx, cancel := context.WithTimeout(ctx, to)
	conn, err := c.Dial(dctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	cancel()
	r.Ms = time.Since(start).Milliseconds()
	if err != nil {
		r.State, r.Error = classify(err)
		return r
	}
	defer conn.Close()
	r.State = "open"
	r.Risky = risky[port]
	_ = conn.SetReadDeadline(time.Now().Add(bto))
	buf := make([]byte, 512)
	n, _ := conn.Read(buf)
	r.Banner = Sanitize(buf[:n])
	return r
}

func classify(err error) (state, msg string) {
	var ne net.Error
	switch {
	case errors.Is(err, netguard.ErrBlocked):
		return "blocked", "indirizzo non consentito"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "closed", ""
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "filtered", ""
	case errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH):
		return "filtered", "host o rete irraggiungibile"
	}
	return "error", err.Error()
}

// Sanitize turns a banner into printable text: CR/LF after text become " | ", runs
// of other non-printable bytes a single "·"; at most 200 characters. Data
// without a printable run of 5+ characters is reported as binary.
func Sanitize(b []byte) string {
	if len(b) > 0 && longestPrintable(b) < 5 {
		return fmt.Sprintf("(dati binari, %d byte)", len(b))
	}
	var sb strings.Builder
	junk := false
	for i := 0; i < len(b); i++ {
		ch := b[i]
		switch {
		case ch == '\r':
			continue
		case ch == '\n' && !junk:
			if i < len(b)-1 && sb.Len() > 0 {
				sb.WriteString(" | ")
			}
			junk = false
		case ch >= 0x20 && ch < 0x7f:
			sb.WriteByte(ch)
			junk = false
		default:
			if !junk && sb.Len() > 0 {
				sb.WriteString("·")
			}
			junk = true
		}
	}
	s := strings.Trim(sb.String(), " |·")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}

func longestPrintable(b []byte) int {
	best, cur := 0, 0
	for _, ch := range b {
		if ch >= 0x20 && ch < 0x7f {
			cur++
			best = max(best, cur)
		} else {
			cur = 0
		}
	}
	return best
}

func summarize(rs []Result) *report.Section {
	s := report.New("ports", "Porte")
	s.Details = rs
	count := map[string]int{}
	var open []string
	for _, r := range rs {
		count[r.State]++
		if r.State == "open" {
			open = append(open, strconv.Itoa(r.Port))
		}
	}
	if len(open) == 0 {
		s.Add(report.StatusInfo, "Nessuna porta aperta tra le %d controllate", len(rs))
	} else {
		s.Add(report.StatusInfo, "Porte aperte: %s", strings.Join(open, ", "))
	}
	s.Add(report.StatusInfo, "%d aperte, %d chiuse, %d filtrate (nessuna risposta)", count["open"], count["closed"], count["filtered"])
	for _, r := range rs {
		if r.State == "open" && r.Risky {
			s.Add(report.StatusWarn, "Porta %d (%s) aperta: servizio che di norma non va esposto su Internet", r.Port, r.Service)
		}
	}
	if count["blocked"] > 0 {
		s.Add(report.StatusFail, "Connessione rifiutata: indirizzo privato o riservato")
	}
	if count["error"] > 0 {
		s.Add(report.StatusWarn, "%d porte con errori di connessione", count["error"])
	}
	return s
}
