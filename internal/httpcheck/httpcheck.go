// Package httpcheck fetches a URL following redirects by hand, recording
// every hop, and analyses the final response: security headers, cookies,
// HTTP/2 and HTTP/3, compression and caching.
//
// All connections go through the injected Dial function (netguard in
// production), including those of the redirect hops.
package httpcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptrace"
	"net/url"
	"sort"
	"strings"
	"time"

	"strumentiweb/internal/report"
)

const (
	UserAgent    = "strumentiweb/1.0 (+controllo HTTP)"
	MaxRedirects = 10
	maxBody      = 256 << 10
)

type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

type Checker struct {
	Dial DialFunc
	// Timeout per single request (default 10s).
	Timeout time.Duration
	// RootCAs for TLS verification; nil = system roots (tests override it).
	RootCAs *x509.CertPool
}

type Hop struct {
	URL      string `json:"url"`
	Status   int    `json:"status,omitempty"`
	Text     string `json:"status_text,omitempty"`
	Location string `json:"location,omitempty"`
	Ms       int64  `json:"ms"`
	Proto    string `json:"proto,omitempty"`
	RemoteIP string `json:"remote_ip,omitempty"`
	Server   string `json:"server,omitempty"`
	TLS      string `json:"tls,omitempty"`
	Insecure bool   `json:"insecure,omitempty"` // fetched without certificate verification
	Error    string `json:"error,omitempty"`
}

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Cookie struct {
	Host     string `json:"host"`
	Name     string `json:"name"`
	Secure   bool   `json:"secure"`
	HttpOnly bool   `json:"httponly"`
	SameSite string `json:"samesite,omitempty"`
	Path     string `json:"path,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Expires  string `json:"expires,omitempty"`
}

type Report struct {
	URL         string            `json:"url"`
	FinalURL    string            `json:"final_url,omitempty"`
	Status      int               `json:"status,omitempty"`
	Hops        []Hop             `json:"hops"`
	Headers     []Header          `json:"headers,omitempty"`
	BodyBytes   int               `json:"body_bytes"`
	BodyCut     bool              `json:"body_truncated,omitempty"`
	TLSError    string            `json:"tls_error,omitempty"`
	InsecureTLS bool              `json:"insecure_tls,omitempty"`
	DurationMs  int64             `json:"duration_ms"`
	Sections    []*report.Section `json:"sections"`
}

// NormalizeURL accepts "example.com" or a full http(s) URL.
func NormalizeURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("URL vuoto")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("URL non valido: %v", err)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, errors.New("sono ammessi solo URL http e https")
	}
	if u.Hostname() == "" {
		return nil, errors.New("URL senza host")
	}
	if u.User != nil {
		return nil, errors.New("credenziali nell'URL non ammesse")
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.Fragment = ""
	return u, nil
}

func (c *Checker) client(insecure bool) (*http.Client, *http.Transport) {
	to := c.Timeout
	if to == 0 {
		to = 10 * time.Second
	}
	tr := &http.Transport{
		DialContext:           c.Dial,
		TLSHandshakeTimeout:   to,
		ResponseHeaderTimeout: to,
		ForceAttemptHTTP2:     true,
		// Keep Content-Encoding visible: we ask for compression ourselves
		// and never decode the body.
		DisableCompression: true,
		MaxIdleConns:       4,
		IdleConnTimeout:    10 * time.Second,
		TLSClientConfig:    &tls.Config{RootCAs: c.RootCAs, InsecureSkipVerify: insecure}, //nolint:gosec // only after reporting the verification error
	}
	jar, _ := cookiejar.New(nil)
	return &http.Client{
		Transport: tr,
		Jar:       jar,
		Timeout:   2 * to,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, tr
}

// Check fetches u and follows up to MaxRedirects redirects.
func (c *Checker) Check(ctx context.Context, u *url.URL) (*Report, error) {
	if c.Dial == nil {
		return nil, errors.New("dialer non configurato")
	}
	start := time.Now()
	rep := &Report{URL: u.String(), Hops: []Hop{}}
	cl, tr := c.client(false)
	defer func() { tr.CloseIdleConnections() }()

	redir := report.New("redirects", "Redirect")
	seen := map[string]bool{}
	var final *response
	var cookies []Cookie
	cur := u
	insecure := false
	for {
		if seen[cur.String()] {
			redir.Add(report.StatusFail, "Redirect circolare: %s è già stato visitato", cur)
			break
		}
		seen[cur.String()] = true
		if len(rep.Hops) > MaxRedirects {
			redir.Add(report.StatusFail, "Troppi redirect (più di %d)", MaxRedirects)
			break
		}
		hop, resp, err := c.fetch(ctx, cl, cur)
		if err != nil && !insecure && cur.Scheme == "https" && isCertError(err) {
			// Report the certificate problem, then retry without
			// verification so that headers can still be analysed.
			rep.TLSError = certErrorText(err)
			insecure = true
			rep.InsecureTLS = true
			tr.CloseIdleConnections()
			cl, tr = c.client(true)
			hop, resp, err = c.fetch(ctx, cl, cur)
		}
		hop.Insecure = insecure && cur.Scheme == "https"
		rep.Hops = append(rep.Hops, hop)
		if err != nil {
			break
		}
		for _, ck := range resp.Cookies() {
			cookies = append(cookies, cookieInfo(cur.Hostname(), ck))
		}
		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
			final = resp
			break
		}
		next, err := cur.Parse(loc)
		if err != nil || (next.Scheme != "http" && next.Scheme != "https") {
			redir.Add(report.StatusFail, "Location non valida: %s", loc)
			final = resp
			break
		}
		next.Fragment = ""
		cur = next
	}
	rep.DurationMs = time.Since(start).Milliseconds()

	if final == nil {
		last := rep.Hops[len(rep.Hops)-1]
		if last.Error != "" && len(rep.Hops) == 1 && rep.TLSError == "" {
			return nil, errors.New(last.Error)
		}
	} else {
		rep.FinalURL = cur.String()
		rep.Status = final.StatusCode
		rep.BodyBytes, rep.BodyCut = final.bodyLen, final.bodyCut
	}

	if rep.TLSError != "" {
		tlsSec := report.New("tls", "Certificato")
		tlsSec.Add(report.StatusFail, "Certificato non valido: %s. I risultati seguenti sono stati ottenuti ignorando la verifica", rep.TLSError)
		rep.Sections = append(rep.Sections, tlsSec)
	}
	analyzeRedirects(redir, u, rep.Hops)
	rep.Sections = append(rep.Sections, redir)
	if final != nil {
		rep.Headers = sortedHeaders(final.Header)
		rep.Sections = append(rep.Sections,
			securitySection(final.Header, cur.Scheme == "https"),
			leakSection(final.Header),
			cookieSection(cookies),
			protocolSection(final),
			cacheSection(final.Header))
	}
	return rep, nil
}

// response wraps the parts of an http.Response that survive body closing.
type response struct {
	*http.Response
	bodyLen int
	bodyCut bool
}

// fetch performs one GET, reading at most maxBody bytes of the body.
func (c *Checker) fetch(ctx context.Context, cl *http.Client, u *url.URL) (Hop, *response, error) {
	hop := Hop{URL: u.String()}
	start := time.Now()
	var remote string
	trace := &httptrace.ClientTrace{GotConn: func(ci httptrace.GotConnInfo) {
		if a, ok := ci.Conn.RemoteAddr().(*net.TCPAddr); ok {
			remote = a.IP.String()
		}
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, u.String(), nil)
	if err != nil {
		hop.Error = err.Error()
		return hop, nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	req.Header.Set("Accept-Language", "it-IT,it;q=0.9,en;q=0.5")
	resp, err := cl.Do(req)
	hop.Ms = time.Since(start).Milliseconds()
	hop.RemoteIP = remote
	if err != nil {
		hop.Error = errorText(err)
		return hop, nil, err
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody+1))
	_ = resp.Body.Close()
	hop.Status = resp.StatusCode
	hop.Text = http.StatusText(resp.StatusCode)
	hop.Location = resp.Header.Get("Location")
	hop.Proto = resp.Proto
	hop.Server = resp.Header.Get("Server")
	if resp.TLS != nil {
		hop.TLS = tls.VersionName(resp.TLS.Version)
	}
	return hop, &response{Response: resp, bodyLen: int(min(n, maxBody)), bodyCut: n > maxBody}, nil
}

func isCertError(err error) bool {
	var ve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var hn x509.HostnameError
	var ci x509.CertificateInvalidError
	return errors.As(err, &ve) || errors.As(err, &ua) || errors.As(err, &hn) || errors.As(err, &ci)
}

func certErrorText(err error) string {
	var hn x509.HostnameError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	switch {
	case errors.As(err, &hn):
		return "il nome host non corrisponde al certificato"
	case errors.As(err, &ua):
		return "emesso da un'autorità non riconosciuta, autofirmato o catena incompleta"
	case errors.As(err, &ci) && ci.Reason == x509.Expired:
		return "scaduto o non ancora valido"
	}
	return err.Error()
}

func errorText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout: il server non ha risposto in tempo"
	case isCertError(err):
		return "certificato non valido: " + certErrorText(err)
	}
	return err.Error()
}

func sortedHeaders(h http.Header) []Header {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []Header
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, Header{Name: k, Value: v})
		}
	}
	return out
}

func cookieInfo(host string, c *http.Cookie) Cookie {
	ck := Cookie{Host: host, Name: c.Name, Secure: c.Secure, HttpOnly: c.HttpOnly, Path: c.Path, Domain: c.Domain}
	switch c.SameSite {
	case http.SameSiteLaxMode:
		ck.SameSite = "Lax"
	case http.SameSiteStrictMode:
		ck.SameSite = "Strict"
	case http.SameSiteNoneMode:
		ck.SameSite = "None"
	}
	if !c.Expires.IsZero() {
		ck.Expires = c.Expires.UTC().Format(time.RFC3339)
	} else if c.MaxAge > 0 {
		ck.Expires = fmt.Sprintf("max-age=%d", c.MaxAge)
	}
	return ck
}
