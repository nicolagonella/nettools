package rdap

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Classic whois (RFC 3912, TCP port 43), used only for TLDs without RDAP
// such as .it. The connection goes through Client.Dial, which must be the
// netguard dialer in production: the whois server name comes from IANA.

// DialFunc matches net.Dialer.DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

const (
	whoisTimeout = 10 * time.Second
	whoisMaxBody = 256 << 10
)

// knownWhois avoids the IANA referral round trip for common registries.
var knownWhois = map[string]string{
	"it": "whois.nic.it",
}

// whoisServer returns the whois server of a TLD: a configured or known one,
// otherwise the "whois:" referral of whois.iana.org (cached).
func (c *Client) whoisServer(ctx context.Context, tld string) (string, error) {
	if s, ok := c.WhoisServers[tld]; ok {
		return s, nil
	}
	if s, ok := knownWhois[tld]; ok {
		return s, nil
	}
	c.mu.Lock()
	s, ok := c.whoisCache[tld]
	c.mu.Unlock()
	if ok {
		return s, nil
	}
	iana := c.IANAWhois
	if iana == "" {
		iana = "whois.iana.org"
	}
	text, err := c.whoisQuery(ctx, iana, tld)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "whois") {
			s = strings.ToLower(strings.TrimSpace(v))
			break
		}
	}
	c.mu.Lock()
	if c.whoisCache == nil {
		c.whoisCache = map[string]string{}
	}
	c.whoisCache[tld] = s
	c.mu.Unlock()
	return s, nil
}

func (c *Client) whoisQuery(ctx context.Context, server, query string) (string, error) {
	port := c.WhoisPort
	if port == "" {
		port = "43"
	}
	ctx, cancel := context.WithTimeout(ctx, whoisTimeout)
	defer cancel()
	conn, err := c.Dial(ctx, "tcp", net.JoinHostPort(server, port))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if _, err := io.WriteString(conn, query+"\r\n"); err != nil {
		return "", err
	}
	b, err := io.ReadAll(io.LimitReader(conn, whoisMaxBody))
	if err != nil && len(b) == 0 {
		return "", err
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n"), nil
}

// lookupWhois is the fallback of lookupDomain for TLDs without RDAP.
func (c *Client) lookupWhois(ctx context.Context, reg, tld string) (*Result, error) {
	server, err := c.whoisServer(ctx, tld)
	if err != nil {
		return nil, errf(http.StatusBadGateway, "il registro .%s non offre RDAP e la ricerca del server whois è fallita: %v", tld, err)
	}
	if server == "" {
		return nil, errf(http.StatusNotFound, "il registro .%s non offre né RDAP né whois", tld)
	}
	text, err := c.whoisQuery(ctx, server, reg)
	if err != nil {
		return nil, errf(http.StatusBadGateway, "errore whois da %s: %v", server, err)
	}
	if notFound(text) {
		return nil, errf(http.StatusNotFound, "%s non risulta registrato (whois %s)", reg, server)
	}
	r := parseWhois(text, c.Now())
	r.Kind, r.Query, r.Source, r.Raw = "domain", reg, "whois://"+server, strings.TrimSpace(text)
	if r.Name == "" {
		r.Name = reg
	}
	note := fmt.Sprintf("Il registro .%s non offre RDAP: dati dal whois classico (%s, porta 43).", tld, server)
	if r.Registered == "" && r.Expires == "" && len(r.Nameservers) == 0 {
		note += " Risposta non interpretata: vedi il testo completo (limite di richieste del registro?)."
	}
	r.Remarks = append([]string{note}, r.Remarks...)
	return r, nil
}

func notFound(text string) bool {
	for _, line := range strings.Split(text, "\n") {
		l := strings.ToLower(strings.TrimSpace(line))
		if strings.HasPrefix(l, "no match") || strings.HasPrefix(l, "not found") || l == "no entries found" ||
			strings.HasPrefix(l, "no data found") || strings.HasPrefix(l, "domain not found") {
			return true
		}
		if k, v, ok := strings.Cut(l, ":"); ok && k == "status" && strings.TrimSpace(v) == "available" {
			return true // whois.nic.it
		}
	}
	return false
}

// Whois output keys, lowercased, mapped to Result fields. Covers the .it
// format and the common ICANN-style "Key: value" layout of other registries.
var (
	keyName       = []string{"domain", "domain name"}
	keyStatus     = []string{"status", "domain status", "state"}
	keyDNSSEC     = []string{"signed", "dnssec"}
	keyCreated    = []string{"created", "creation date", "registered", "registered on", "registration date", "created on"}
	keyExpires    = []string{"expire date", "registry expiry date", "expiry date", "expiration date", "expires", "expires on", "paid-till", "registrar registration expiration date"}
	keyChanged    = []string{"last update", "updated date", "last updated", "last modified", "changed", "modified"}
	keyRegistrar  = []string{"registrar", "registrar name", "sponsoring registrar"}
	keyNameserver = []string{"name server", "nameserver", "nserver", "name servers"}
)

func has(keys []string, k string) bool {
	for _, x := range keys {
		if x == k {
			return true
		}
	}
	return false
}

// Section titles of the .it format that describe a contact.
var contactRole = map[string]string{
	"registrant":         "registrant",
	"admin contact":      "administrative",
	"technical contacts": "technical",
	"technical contact":  "technical",
}

// parseWhois turns whois text into a Result. Top-level "Key: value" lines
// are domain fields; a non-indented line without a value opens a section
// (.it: Registrant, Registrar, Nameservers, contacts) whose indented lines
// belong to it, and indented lines without a key continue the previous value.
func parseWhois(text string, now time.Time) *Result {
	r := &Result{}
	var (
		section string
		contact *Contact
		lastKey string
		regOrg  string
		regName string
	)
	flush := func() {
		if contact != nil && !contact.empty() {
			r.Contacts = append(r.Contacts, *contact)
		}
		contact = nil
	}
	setDNSSEC := func(v string) {
		v = strings.ToLower(v)
		b := strings.HasPrefix(v, "yes") || strings.HasPrefix(v, "signed")
		if b || strings.HasPrefix(v, "no") || strings.HasPrefix(v, "unsigned") {
			r.DNSSEC = &b
		}
	}
	addNS := func(v string) {
		if f := strings.Fields(v); len(f) > 0 {
			ns := strings.ToLower(strings.TrimSuffix(f[0], "."))
			for _, x := range r.Nameservers {
				if x == ns {
					return
				}
			}
			r.Nameservers = append(r.Nameservers, ns)
		}
	}

	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			flush()
			section, lastKey = "", ""
			continue
		}
		if strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "%") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ">>>") {
			continue
		}
		indented := line[0] == ' ' || line[0] == '\t'
		k, v, hasColon := strings.Cut(trimmed, ":")
		key := strings.ToLower(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		isKV := hasColon && key != "" && !strings.Contains(key, "//")

		if !indented && !isKV {
			flush()
			section, lastKey = strings.ToLower(trimmed), ""
			if role, ok := contactRole[section]; ok {
				contact = &Contact{Roles: []string{role}}
			}
			continue
		}
		if !indented {
			section = ""
		}

		switch {
		case section == "nameservers":
			addNS(trimmed)
		case !isKV:
			// Continuation of a multi-line value (e.g. .it addresses).
			if contact != nil && lastKey == "address" {
				contact.Address += ", " + trimmed
			}
		case section == "registrar":
			switch key {
			case "organization":
				regOrg = v
			case "name":
				regName = v
			}
		case contact != nil:
			switch key {
			case "name":
				if contact.Name != "" { // a new contact in the same section
					roles := contact.Roles
					flush()
					contact = &Contact{Roles: roles}
				}
				contact.Name = v
			case "organization", "organisation":
				contact.Org = v
			case "address":
				contact.Address = v
			case "contactid", "id":
				contact.Handle = v
			case "email", "e-mail":
				contact.Emails = append(contact.Emails, v)
			case "phone", "telephone":
				contact.Phones = append(contact.Phones, v)
			}
		case section == "":
			switch {
			case v == "":
			case has(keyName, key):
				r.Name = strings.ToLower(v)
			case has(keyStatus, key):
				if f := strings.Fields(v); len(f) > 0 {
					r.Status = append(r.Status, f[0])
				}
			case has(keyDNSSEC, key):
				setDNSSEC(v)
			case has(keyCreated, key):
				r.Registered = whoisDate(v)
			case has(keyExpires, key):
				r.Expires = whoisDate(v)
			case has(keyChanged, key):
				r.LastChanged = whoisDate(v)
			case has(keyRegistrar, key):
				regOrg = v
			case has(keyNameserver, key):
				addNS(v)
			}
		}
		if isKV {
			lastKey = key
		}
	}
	flush()

	if regOrg != "" || regName != "" {
		r.Registrar = &Contact{Name: regOrg, Handle: regName, Roles: []string{"registrar"}}
		if regOrg == "" {
			r.Registrar.Name = regName
		}
	}
	for _, ev := range []struct{ action, date string }{
		{"registration", r.Registered}, {"expiration", r.Expires}, {"last changed", r.LastChanged},
	} {
		if ev.date != "" {
			r.Events = append(r.Events, Event{Action: ev.action, Date: ev.date})
		}
	}
	if t, err := time.Parse(time.RFC3339, r.Expires); err == nil {
		d := int(t.Sub(now).Hours() / 24)
		r.ExpiresInDays = &d
	}
	return r
}

var whoisLayouts = []string{
	time.RFC3339, "2006-01-02T15:04:05Z", "2006-01-02 15:04:05", "2006-01-02", "2006.01.02",
	"02-Jan-2006", "02.01.2006", "2006-01-02T15:04:05", "2006-01-02 15:04:05 MST",
}

// whoisDate normalizes a whois date to RFC 3339 (UTC) when it is parseable,
// otherwise returns it unchanged.
func whoisDate(s string) string {
	for _, l := range whoisLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return s
}
