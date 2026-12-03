package mailcheck

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// RFC 7208 §4.6.4 limits.
const (
	spfMaxLookups = 10
	spfMaxVoid    = 2
	spfMaxDepth   = 10
)

// SPFNode is the include/redirect tree shown in the UI.
type SPFNode struct {
	Domain   string     `json:"domain"`
	Via      string     `json:"via,omitempty"` // "include" or "redirect"
	Record   string     `json:"record,omitempty"`
	Error    string     `json:"error,omitempty"`
	Children []*SPFNode `json:"children,omitempty"`
}

type spfTerm struct {
	Qualifier byte
	Name      string // lowercase mechanism or modifier name
	Arg       string
	Modifier  bool
}

var spfMechanisms = map[string]bool{
	"all": true, "include": true, "a": true, "mx": true,
	"ptr": true, "ip4": true, "ip6": true, "exists": true,
}

func parseSPF(rec string) ([]spfTerm, error) {
	fields := strings.Fields(rec)
	if len(fields) == 0 || !strings.EqualFold(fields[0], "v=spf1") {
		return nil, errors.New("manca v=spf1")
	}
	var terms []spfTerm
	for _, f := range fields[1:] {
		if i := strings.IndexAny(f, ":=/"); i > 0 && f[i] == '=' {
			terms = append(terms, spfTerm{Name: strings.ToLower(f[:i]), Arg: f[i+1:], Modifier: true})
			continue
		}
		t := spfTerm{Qualifier: '+'}
		if strings.ContainsRune("+-~?", rune(f[0])) {
			t.Qualifier, f = f[0], f[1:]
		}
		name, arg := f, ""
		if i := strings.IndexAny(f, ":/"); i >= 0 {
			name, arg = f[:i], strings.TrimPrefix(f[i:], ":")
		}
		t.Name, t.Arg = strings.ToLower(name), arg
		if !spfMechanisms[t.Name] {
			return terms, fmt.Errorf("meccanismo sconosciuto %q", f)
		}
		terms = append(terms, t)
	}
	return terms, nil
}

func (c *Checker) checkSPF(ctx context.Context, domain string) *Section {
	s := newSection("spf", "SPF")
	recs, err := c.txtWithPrefix(ctx, domain, "v=spf1")
	if err != nil {
		s.Add(StatusFail, "Errore DNS: %v", err)
		return s
	}
	s.Records = recs
	switch {
	case len(recs) == 0:
		s.Add(StatusFail, "Nessun record SPF: i destinatari non possono verificare quali server inviano per il dominio")
		return s
	case len(recs) > 1:
		s.Add(StatusFail, "Trovati %d record SPF: ne è ammesso uno solo (permerror)", len(recs))
		return s
	}
	c.evalSPF(ctx, s, domain, recs[0])
	return s
}

// evalSPF walks the include/redirect tree of record (published at domain)
// and adds the lookup-count findings to s.
func (c *Checker) evalSPF(ctx context.Context, s *Section, domain, record string) {
	w := &spfWalker{c: c, sec: s, path: map[string]bool{strings.ToLower(trimDot(domain)): true}}
	root := &SPFNode{Domain: domain, Record: record}
	w.walk(ctx, root, 0, true)
	s.Details = root

	switch {
	case w.lookups > spfMaxLookups:
		s.Add(StatusFail, "%d lookup DNS: superato il limite di %d (permerror, SPF fallisce sempre)", w.lookups, spfMaxLookups)
	case w.lookups >= spfMaxLookups-1:
		s.Add(StatusWarn, "%d lookup DNS su %d: vicino al limite, un provider che aggiunge un include basta a romperlo", w.lookups, spfMaxLookups)
	default:
		s.Add(StatusOK, "%d lookup DNS su %d consentiti", w.lookups, spfMaxLookups)
	}
	if w.voids > spfMaxVoid {
		s.Add(StatusFail, "%d lookup senza risposta (void): il limite è %d", w.voids, spfMaxVoid)
	}
}

type spfWalker struct {
	c       *Checker
	sec     *Section
	lookups int
	voids   int
	path    map[string]bool // domains on the current recursion path (loop detection)
}

func (w *spfWalker) walk(ctx context.Context, node *SPFNode, depth int, top bool) {
	terms, err := parseSPF(node.Record)
	if err != nil {
		node.Error = err.Error()
		w.sec.Add(StatusFail, "%s: %v", node.Domain, err)
	}
	var redirect string
	hasAll := false
	for _, t := range terms {
		if t.Modifier {
			if t.Name == "redirect" {
				redirect = t.Arg
			}
			continue
		}
		switch t.Name {
		case "include":
			w.lookups++
			node.Children = append(node.Children, w.follow(ctx, t.Arg, depth, "include"))
		case "a", "mx", "exists":
			w.lookups++
		case "ptr":
			w.lookups++
			w.sec.Add(StatusWarn, "%s usa il meccanismo \"ptr\", sconsigliato dalla RFC 7208", node.Domain)
		case "ip4", "ip6":
			if !validIPArg(t.Name, t.Arg) {
				w.sec.Add(StatusFail, "%s: indirizzo non valido %s:%s", node.Domain, t.Name, t.Arg)
			}
		case "all":
			hasAll = true
			if top {
				w.evalAll(t.Qualifier)
			}
		}
	}
	if redirect != "" && !hasAll {
		w.lookups++
		node.Children = append(node.Children, w.follow(ctx, redirect, depth, "redirect"))
	}
	if top && !hasAll && redirect == "" {
		w.sec.Add(StatusWarn, "Il record non termina con \"all\": il risultato predefinito è neutral (?all)")
	}
}

func (w *spfWalker) evalAll(q byte) {
	switch q {
	case '-':
		w.sec.Add(StatusOK, "Termina con -all: i server non autorizzati vengono rifiutati")
	case '~':
		w.sec.Add(StatusOK, "Termina con ~all (softfail): scelta comune, la protezione effettiva la dà DMARC")
	case '?':
		w.sec.Add(StatusWarn, "Termina con ?all (neutral): non offre alcuna protezione")
	case '+':
		w.sec.Add(StatusFail, "+all autorizza qualsiasi server a inviare per il dominio")
	}
}

func (w *spfWalker) follow(ctx context.Context, domain string, depth int, via string) *SPFNode {
	node := &SPFNode{Domain: domain, Via: via}
	if strings.Contains(domain, "%") {
		node.Error = "contiene macro, non valutato"
		w.sec.Add(StatusInfo, "%s:%s usa macro SPF che non vengono espanse", via, domain)
		return node
	}
	if depth >= spfMaxDepth {
		node.Error = "troppi livelli di annidamento"
		w.sec.Add(StatusFail, "Annidamento SPF oltre %d livelli", spfMaxDepth)
		return node
	}
	key := strings.ToLower(trimDot(domain))
	if w.path[key] {
		node.Error = "riferimento ciclico"
		w.sec.Add(StatusFail, "Riferimento SPF ciclico su %s", domain)
		return node
	}
	recs, err := w.c.txtWithPrefix(ctx, domain, "v=spf1")
	switch {
	case err != nil:
		node.Error = err.Error()
		w.sec.Add(StatusFail, "%s:%s: %v", via, domain, err)
	case len(recs) == 0:
		w.voids++
		node.Error = "nessun record SPF"
		w.sec.Add(StatusFail, "%s:%s non pubblica un record SPF (permerror)", via, domain)
	case len(recs) > 1:
		node.Error = "più record SPF"
		w.sec.Add(StatusFail, "%s:%s pubblica %d record SPF (permerror)", via, domain, len(recs))
	default:
		node.Record = recs[0]
		w.path[key] = true
		w.walk(ctx, node, depth+1, false)
		delete(w.path, key)
	}
	return node
}

func validIPArg(mech, arg string) bool {
	var a netip.Addr
	if strings.Contains(arg, "/") {
		p, err := netip.ParsePrefix(arg)
		if err != nil {
			return false
		}
		a = p.Addr()
	} else {
		var err error
		if a, err = netip.ParseAddr(arg); err != nil {
			return false
		}
	}
	if mech == "ip4" {
		return a.Is4()
	}
	return a.Is6()
}
