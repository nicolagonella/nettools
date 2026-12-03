package rdap

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"
)

// object is the subset of an RDAP response (domain, ip network, autnum or
// entity) that gets normalized.
type object struct {
	Handle      string   `json:"handle"`
	LDHName     string   `json:"ldhName"`
	UnicodeName string   `json:"unicodeName"`
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Country     string   `json:"country"`
	Status      []string `json:"status"`
	Events      []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
	Entities    []entity `json:"entities"`
	Nameservers []struct {
		LDHName string `json:"ldhName"`
	} `json:"nameservers"`
	SecureDNS *struct {
		DelegationSigned *bool `json:"delegationSigned"`
	} `json:"secureDNS"`
	Remarks []struct {
		Title       string   `json:"title"`
		Description []string `json:"description"`
	} `json:"remarks"`
	Links []struct {
		Rel  string `json:"rel"`
		Href string `json:"href"`
		Type string `json:"type"`
	} `json:"links"`

	StartAddress string `json:"startAddress"`
	EndAddress   string `json:"endAddress"`
	IPVersion    string `json:"ipVersion"`
	ParentHandle string `json:"parentHandle"`
	CIDRs        []struct {
		V4Prefix string `json:"v4prefix"`
		V6Prefix string `json:"v6prefix"`
		Length   int    `json:"length"`
	} `json:"cidr0_cidrs"`

	StartAutnum *uint32 `json:"startAutnum"`
	EndAutnum   *uint32 `json:"endAutnum"`
}

type entity struct {
	Handle    string          `json:"handle"`
	Roles     []string        `json:"roles"`
	VCard     json.RawMessage `json:"vcardArray"`
	PublicIDs []struct {
		Type       string `json:"type"`
		Identifier string `json:"identifier"`
	} `json:"publicIds"`
	Entities []entity `json:"entities"`
}

type Event struct {
	Action string `json:"action"`
	Date   string `json:"date"`
}

// Contact is a normalized RDAP entity.
type Contact struct {
	Handle  string   `json:"handle,omitempty"`
	Roles   []string `json:"roles,omitempty"`
	Name    string   `json:"name,omitempty"`
	Org     string   `json:"org,omitempty"`
	Kind    string   `json:"kind,omitempty"`
	Emails  []string `json:"emails,omitempty"`
	Phones  []string `json:"phones,omitempty"`
	Address string   `json:"address,omitempty"`
	IANAID  string   `json:"iana_id,omitempty"`
}

// Result is the normalized answer; fields are filled according to Kind.
type Result struct {
	Kind   string `json:"kind"` // domain, ip, asn
	Query  string `json:"query"`
	Source string `json:"source"`

	Handle   string    `json:"handle,omitempty"`
	Name     string    `json:"name,omitempty"`
	Unicode  string    `json:"unicode_name,omitempty"`
	Type     string    `json:"type,omitempty"`
	Country  string    `json:"country,omitempty"`
	Status   []string  `json:"status,omitempty"`
	Events   []Event   `json:"events,omitempty"`
	Contacts []Contact `json:"contacts,omitempty"`
	Remarks  []string  `json:"remarks,omitempty"`
	Related  []string  `json:"related,omitempty"`

	// Domain.
	Registrar     *Contact `json:"registrar,omitempty"`
	Nameservers   []string `json:"nameservers,omitempty"`
	DNSSEC        *bool    `json:"dnssec,omitempty"`
	Registered    string   `json:"registered,omitempty"`
	Expires       string   `json:"expires,omitempty"`
	ExpiresInDays *int     `json:"expires_in_days,omitempty"`
	LastChanged   string   `json:"last_changed,omitempty"`

	// IP network.
	Start  string   `json:"start,omitempty"`
	End    string   `json:"end,omitempty"`
	CIDRs  []string `json:"cidrs,omitempty"`
	Parent string   `json:"parent,omitempty"`

	// Autonomous system.
	StartAS *uint32 `json:"start_as,omitempty"`
	EndAS   *uint32 `json:"end_as,omitempty"`

	Abuse *Contact `json:"abuse,omitempty"`
	Raw   string   `json:"raw,omitempty"`
}

func normalize(kind string, o *object, now time.Time) *Result {
	r := &Result{Kind: kind, Handle: o.Handle, Type: o.Type, Country: o.Country, Status: o.Status}
	r.Name = o.Name
	if o.LDHName != "" {
		r.Name = strings.ToLower(o.LDHName)
	}
	if o.UnicodeName != "" && !strings.EqualFold(o.UnicodeName, o.LDHName) {
		r.Unicode = o.UnicodeName
	}
	for _, e := range o.Events {
		r.Events = append(r.Events, Event{Action: e.Action, Date: e.Date})
		switch e.Action {
		case "registration":
			r.Registered = e.Date
		case "expiration":
			r.Expires = e.Date
			if t, err := time.Parse(time.RFC3339, e.Date); err == nil {
				d := int(t.Sub(now).Hours() / 24)
				r.ExpiresInDays = &d
			}
		case "last changed":
			r.LastChanged = e.Date
		}
	}
	for _, ns := range o.Nameservers {
		if ns.LDHName != "" {
			r.Nameservers = append(r.Nameservers, strings.ToLower(strings.TrimSuffix(ns.LDHName, ".")))
		}
	}
	if o.SecureDNS != nil {
		r.DNSSEC = o.SecureDNS.DelegationSigned
	}
	for _, rm := range o.Remarks {
		txt := strings.TrimSpace(strings.Join(rm.Description, "\n"))
		if rm.Title != "" && txt != "" {
			txt = rm.Title + ": " + txt
		} else if txt == "" {
			txt = rm.Title
		}
		if txt != "" {
			r.Remarks = append(r.Remarks, txt)
		}
	}
	for _, l := range o.Links {
		if l.Rel == "related" && strings.HasPrefix(l.Href, "https://") && !slices.Contains(r.Related, l.Href) {
			r.Related = append(r.Related, l.Href)
		}
	}
	r.Start, r.End, r.Parent = o.StartAddress, o.EndAddress, o.ParentHandle
	for _, c := range o.CIDRs {
		p := c.V4Prefix
		if p == "" {
			p = c.V6Prefix
		}
		if p != "" {
			r.CIDRs = append(r.CIDRs, fmt.Sprintf("%s/%d", p, c.Length))
		}
	}
	r.StartAS, r.EndAS = o.StartAutnum, o.EndAutnum

	// Entities: flatten one level of nesting (the abuse contact of a
	// registrar is usually nested inside it).
	var walk func(es []entity, depth int)
	walk = func(es []entity, depth int) {
		for _, e := range es {
			c := toContact(e)
			if c.empty() {
				if depth < 2 {
					walk(e.Entities, depth+1)
				}
				continue
			}
			switch {
			case slices.Contains(e.Roles, "registrar") && r.Registrar == nil:
				r.Registrar = &c
			case slices.Contains(e.Roles, "abuse") && r.Abuse == nil:
				r.Abuse = &c
			}
			dup := slices.ContainsFunc(r.Contacts, func(o Contact) bool {
				return c.Handle != "" && o.Handle == c.Handle && slices.Equal(o.Roles, c.Roles)
			})
			if !slices.Contains(e.Roles, "registrar") && !dup {
				r.Contacts = append(r.Contacts, c)
			}
			if depth < 2 {
				walk(e.Entities, depth+1)
			}
		}
	}
	walk(o.Entities, 0)
	return r
}

func (c *Contact) empty() bool {
	return c.Handle == "" && c.Name == "" && c.Org == "" && len(c.Emails) == 0 && len(c.Phones) == 0
}

func toContact(e entity) Contact {
	c := parseVCard(e.VCard)
	c.Handle, c.Roles = e.Handle, e.Roles
	for _, id := range e.PublicIDs {
		if strings.Contains(strings.ToLower(id.Type), "iana") {
			c.IANAID = id.Identifier
		}
	}
	return c
}

// parseVCard is a tolerant jCard (RFC 7095) parser for fn, org, kind, email,
// tel and adr: ["vcard", [[name, params, type, value...], ...]].
func parseVCard(raw json.RawMessage) Contact {
	var c Contact
	var top []json.RawMessage
	if len(raw) == 0 || json.Unmarshal(raw, &top) != nil || len(top) < 2 {
		return c
	}
	var props [][]json.RawMessage
	if json.Unmarshal(top[1], &props) != nil {
		return c
	}
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var name string
		if json.Unmarshal(p[0], &name) != nil {
			continue
		}
		var params map[string]any
		_ = json.Unmarshal(p[1], &params)
		val := flatten(p[3:])
		switch strings.ToLower(name) {
		case "fn":
			c.Name = val
		case "org":
			c.Org = val
		case "kind":
			c.Kind = val
		case "email":
			if val != "" {
				c.Emails = append(c.Emails, val)
			}
		case "tel":
			val = strings.TrimPrefix(val, "tel:")
			if val != "" {
				c.Phones = append(c.Phones, val)
			}
		case "adr":
			if l, ok := params["label"].(string); ok && strings.TrimSpace(l) != "" {
				c.Address = strings.Join(strings.Fields(strings.ReplaceAll(l, "\n", ", ")), " ")
			} else {
				c.Address = val
			}
		}
	}
	return c
}

// flatten joins the non-empty strings found in (possibly nested) jCard values.
func flatten(vals []json.RawMessage) string {
	var parts []string
	var rec func(v any)
	rec = func(v any) {
		switch t := v.(type) {
		case string:
			if s := strings.TrimSpace(t); s != "" {
				parts = append(parts, s)
			}
		case []any:
			for _, x := range t {
				rec(x)
			}
		case float64:
			parts = append(parts, fmt.Sprint(t))
		}
	}
	for _, raw := range vals {
		var v any
		if json.Unmarshal(raw, &v) == nil {
			rec(v)
		}
	}
	return strings.Join(parts, ", ")
}
