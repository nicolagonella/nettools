package rdap

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const domainJSON = `{
  "objectClassName": "domain", "handle": "2336799_DOMAIN_COM-VRSN", "ldhName": "EXAMPLE.COM",
  "status": ["client delete prohibited"],
  "events": [
    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
    {"eventAction": "expiration", "eventDate": "EXPIRES"},
    {"eventAction": "last changed", "eventDate": "2024-08-14T07:01:34Z"}
  ],
  "secureDNS": {"delegationSigned": true},
  "nameservers": [{"ldhName": "A.IANA-SERVERS.NET"}, {"ldhName": "B.IANA-SERVERS.NET"}],
  "links": [{"rel": "related", "href": "https://rdap.registrar.test/domain/EXAMPLE.COM"}],
  "entities": [{
    "objectClassName": "entity", "handle": "376", "roles": ["registrar"],
    "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
    "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "RESERVED-Internet Assigned Numbers Authority"]]],
    "entities": [{
      "roles": ["abuse"],
      "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Abuse"],
        ["tel", {"type": "voice"}, "uri", "tel:+1.3108239358"], ["email", {}, "text", "abuse@iana.org"]]]
    }]
  }]
}`

const ipJSON = `{
  "objectClassName": "ip network", "handle": "NET-8-8-8-0-2", "startAddress": "8.8.8.0", "endAddress": "8.8.8.255",
  "ipVersion": "v4", "name": "GOGL", "type": "DIRECT ALLOCATION", "parentHandle": "NET-8-0-0-0-0",
  "cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}],
  "entities": [{"handle": "GOGL", "roles": ["registrant"],
    "vcardArray": ["vcard", [["fn", {}, "text", "Google LLC"],
      ["adr", {"label": "1600 Amphitheatre Parkway\nMountain View\nCA\n94043\nUnited States"}, "text", ["", "", "", "", "", "", ""]],
      ["kind", {}, "text", "org"]]],
    "entities": [{"handle": "ABUSE5250-ARIN", "roles": ["abuse"],
      "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"], ["org", {}, "text", "Abuse"], ["email", {}, "text", "network-abuse@google.com"]]]}]
  }]
}`

const asnJSON = `{"objectClassName": "autnum", "handle": "AS3269", "startAutnum": 3269, "endAutnum": 3269, "name": "ASN-IBSNAZ", "country": "IT",
  "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"], ["email", {}, "text", "abuse@example.it"],
    ["adr", {}, "text", ["", "", "Via Roma 1", "Roma", "", "00100", "Italy"]]]]}]}`

func newTestClient(t *testing.T) (*Client, *atomic.Int32) {
	var bootHits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		base := srv.URL + "/rdap"
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/boot/dns.json":
			bootHits.Add(1)
			_, _ = w.Write([]byte(`{"services": [[["com", "net"], ["` + base + `", "http://ignored.test/"]]]}`))
		case "/boot/ipv4.json":
			_, _ = w.Write([]byte(`{"services": [[["8.0.0.0/8"], ["` + base + `/"]], [["0.0.0.0/0"], ["http://wrong.test/"]]]}`))
		case "/boot/ipv6.json":
			_, _ = w.Write([]byte(`{"services": []}`))
		case "/boot/asn.json":
			_, _ = w.Write([]byte(`{"services": [[["1-1876", "3000-3400"], ["` + base + `/"]]]}`))
		case "/rdap/domain/example.com":
			exp := time.Now().Add(10 * 24 * time.Hour).UTC().Format(time.RFC3339)
			_, _ = w.Write([]byte(strings.Replace(domainJSON, "EXPIRES", exp, 1)))
		case "/rdap/ip/8.8.8.8":
			_, _ = w.Write([]byte(ipJSON))
		case "/rdap/autnum/3269":
			_, _ = w.Write([]byte(asnJSON))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c := New(srv.Client())
	c.Bootstrap = srv.URL + "/boot/"
	return c, &bootHits
}

func TestDomain(t *testing.T) {
	c, hits := newTestClient(t)
	r, err := c.Lookup(context.Background(), "www.Example.com")
	if err != nil {
		t.Fatal(err)
	}
	if r.Query != "example.com" || r.Name != "example.com" || r.Kind != "domain" {
		t.Errorf("query %q name %q kind %q", r.Query, r.Name, r.Kind)
	}
	if r.Registrar == nil || r.Registrar.IANAID != "376" || !strings.HasPrefix(r.Registrar.Name, "RESERVED") {
		t.Errorf("registrar %+v", r.Registrar)
	}
	if r.Abuse == nil || r.Abuse.Emails[0] != "abuse@iana.org" || r.Abuse.Phones[0] != "+1.3108239358" {
		t.Errorf("abuse %+v", r.Abuse)
	}
	if r.DNSSEC == nil || !*r.DNSSEC || len(r.Nameservers) != 2 || r.Nameservers[0] != "a.iana-servers.net" {
		t.Errorf("dnssec %v ns %v", r.DNSSEC, r.Nameservers)
	}
	if r.ExpiresInDays == nil || *r.ExpiresInDays != 9 && *r.ExpiresInDays != 10 {
		t.Errorf("expires in %v", r.ExpiresInDays)
	}
	if r.Registered != "1995-08-14T04:00:00Z" || len(r.Related) != 1 || !strings.Contains(r.Raw, "\n  ") {
		t.Errorf("registered %q related %v", r.Registered, r.Related)
	}
	// Bootstrap is cached.
	if _, err := c.Lookup(context.Background(), "example.com"); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 1 {
		t.Errorf("bootstrap fetched %d times", hits.Load())
	}
}

func TestNoRDAP(t *testing.T) {
	c, _ := newTestClient(t)
	_, err := c.Lookup(context.Background(), "repubblica.it")
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusNotFound || !strings.Contains(e.Msg, "il registro .it non offre RDAP") {
		t.Errorf("err = %v", err)
	}
	_, err = c.Lookup(context.Background(), "missing.com")
	if !errors.As(err, &e) || e.Status != http.StatusNotFound {
		t.Errorf("missing: err = %v", err)
	}
}

func TestIP(t *testing.T) {
	c, _ := newTestClient(t)
	r, err := c.Lookup(context.Background(), "8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "GOGL" || len(r.CIDRs) != 1 || r.CIDRs[0] != "8.8.8.0/24" || r.Start != "8.8.8.0" {
		t.Errorf("%+v", r)
	}
	if r.Abuse == nil || r.Abuse.Emails[0] != "network-abuse@google.com" {
		t.Errorf("abuse %+v", r.Abuse)
	}
	if len(r.Contacts) == 0 || r.Contacts[0].Name != "Google LLC" || !strings.HasPrefix(r.Contacts[0].Address, "1600 Amphitheatre Parkway, Mountain View") {
		t.Errorf("contacts %+v", r.Contacts)
	}
	if _, err := c.Lookup(context.Background(), "192.168.1.1"); err == nil {
		t.Error("private address accepted")
	}
}

func TestASN(t *testing.T) {
	c, _ := newTestClient(t)
	for _, q := range []string{"AS3269", "as3269", "3269"} {
		r, err := c.Lookup(context.Background(), q)
		if err != nil {
			t.Fatal(q, err)
		}
		if r.Query != "AS3269" || r.Name != "ASN-IBSNAZ" || r.StartAS == nil || *r.StartAS != 3269 {
			t.Errorf("%s: %+v", q, r)
		}
		if r.Abuse == nil || r.Abuse.Address != "Via Roma 1, Roma, 00100, Italy" {
			t.Errorf("abuse %+v", r.Abuse)
		}
	}
	if _, err := c.Lookup(context.Background(), "AS99999"); err == nil {
		t.Error("unknown ASN accepted")
	}
}

const itWhois = `*********************************************************************
* Please note that the following result could be a subgroup of      *
*********************************************************************

Domain:             repubblica.it
Status:             ok
Signed:             no
Created:            1996-05-15 00:00:00
Last Update:        2026-02-01 00:44:11
Expire Date:        2027-01-16

Registrant
  Organization:     Gedi Digital S.r.l
  Address:          Via Ernesto Lugaro
                    15
                    Torino
  Created:          2020-11-17 18:26:41

Admin Contact
  Name:             Mario Rossi
  Organization:     Gedi Digital S.r.l

Registrar
  Organization:     Gandi SAS
  Name:             GANDI-REG
  Web:              http://www.gandi.net
  DNSSEC:           no


Nameservers
  ns-1541.awsdns-00.co.uk
  ns-1477.awsdns-56.org
`

// whoisServer starts a fake port-43 server: "xx" gets an IANA-style
// referral, "free.it" is not registered, anything else gets itWhois.
func whoisServer(t *testing.T) (host, port string, queries *atomic.Int32) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	queries = &atomic.Int32{}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			queries.Add(1)
			line, _ := bufio.NewReader(conn).ReadString('\n')
			switch strings.TrimSpace(line) {
			case "xx":
				_, _ = io.WriteString(conn, "domain: XX\r\nwhois:        127.0.0.1\r\n")
			case "free.it":
				_, _ = io.WriteString(conn, "Domain:             free.it\r\nStatus:             AVAILABLE\r\n")
			default:
				_, _ = io.WriteString(conn, strings.ReplaceAll(itWhois, "\n", "\r\n"))
			}
			_ = conn.Close()
		}
	}()
	host, port, _ = net.SplitHostPort(ln.Addr().String())
	return host, port, queries
}

func TestWhois43(t *testing.T) {
	c, _ := newTestClient(t)
	host, port, queries := whoisServer(t)
	c.Dial = (&net.Dialer{}).DialContext
	c.WhoisServers = map[string]string{"it": host}
	c.WhoisPort = port
	c.Now = func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) }

	r, err := c.Lookup(context.Background(), "www.repubblica.it")
	if err != nil {
		t.Fatal(err)
	}
	if r.Query != "repubblica.it" || r.Name != "repubblica.it" || r.Source != "whois://"+host || r.Kind != "domain" {
		t.Errorf("query %q name %q source %q", r.Query, r.Name, r.Source)
	}
	if r.Registered != "1996-05-15T00:00:00Z" || r.Expires != "2027-01-16T00:00:00Z" || r.LastChanged != "2026-02-01T00:44:11Z" {
		t.Errorf("dates %q %q %q", r.Registered, r.Expires, r.LastChanged)
	}
	if r.ExpiresInDays == nil || *r.ExpiresInDays != 44 {
		t.Errorf("expires in %v", r.ExpiresInDays)
	}
	if r.DNSSEC == nil || *r.DNSSEC || len(r.Status) != 1 || r.Status[0] != "ok" {
		t.Errorf("dnssec %v status %v", r.DNSSEC, r.Status)
	}
	if r.Registrar == nil || r.Registrar.Name != "Gandi SAS" || r.Registrar.Handle != "GANDI-REG" {
		t.Errorf("registrar %+v", r.Registrar)
	}
	if len(r.Nameservers) != 2 || r.Nameservers[1] != "ns-1477.awsdns-56.org" {
		t.Errorf("ns %v", r.Nameservers)
	}
	if len(r.Contacts) != 2 || r.Contacts[0].Roles[0] != "registrant" || r.Contacts[0].Address != "Via Ernesto Lugaro, 15, Torino" ||
		r.Contacts[1].Name != "Mario Rossi" || r.Contacts[1].Roles[0] != "administrative" {
		t.Errorf("contacts %+v", r.Contacts)
	}
	if len(r.Remarks) == 0 || !strings.Contains(r.Remarks[0], "porta 43") || !strings.Contains(r.Raw, "Gandi SAS") {
		t.Errorf("remarks %v", r.Remarks)
	}

	_, err = c.Lookup(context.Background(), "free.it")
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusNotFound || !strings.Contains(e.Msg, "non risulta registrato") {
		t.Errorf("free.it: err = %v", err)
	}

	// Unknown TLD: referral from the IANA server, then cached.
	c.WhoisServers = nil
	c.IANAWhois = host
	before := queries.Load()
	for range 2 {
		if r, err := c.Lookup(context.Background(), "example.xx"); err != nil || r.Name != "repubblica.it" {
			t.Fatalf("referral: %v %v", r, err)
		}
	}
	if n := queries.Load() - before; n != 3 {
		t.Errorf("whois queries = %d, want 3 (1 referral + 2 lookups)", n)
	}
}
