package mailheaders

import (
	"regexp"
	"strings"
)

// AuthResult is one method result of an Authentication-Results header.
type AuthResult struct {
	Method  string            `json:"method"` // spf, dkim, dmarc, arc, ...
	Result  string            `json:"result"` // pass, fail, ...
	Props   map[string]string `json:"props,omitempty"`
	Comment string            `json:"comment,omitempty"`
}

// AuthHeader is one Authentication-Results (or Received-SPF) header.
// Index 0 is the topmost one, added by the last receiving server.
type AuthHeader struct {
	Index      int          `json:"index"`
	Header     string       `json:"header"`
	AuthServID string       `json:"authserv_id"`
	Results    []AuthResult `json:"results"`
}

// DKIMSig is a DKIM-Signature header (only the informative tags).
type DKIMSig struct {
	Domain    string   `json:"d"`
	Selector  string   `json:"s"`
	Algorithm string   `json:"a,omitempty"`
	Identity  string   `json:"i,omitempty"`
	Headers   []string `json:"h,omitempty"`
	Aligned   bool     `json:"aligned"`
	Result    string   `json:"result,omitempty"` // from Authentication-Results, if found
}

// ARCInfo summarizes the ARC-Seal headers.
type ARCInfo struct {
	Count int    `json:"count"`
	CV    string `json:"cv,omitempty"` // cv= of the highest instance
	Last  int    `json:"last,omitempty"`
}

// splitTop splits s on sep outside parentheses and double quotes.
func splitTop(s string, sep byte) []string {
	var out []string
	depth, quoted, start := 0, false, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')' && depth > 0:
			depth--
		case c == sep && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

var (
	methodRe = regexp.MustCompile(`(?i)^\s*([a-z0-9_.-]+)\s*=\s*([a-z0-9_-]+)`)
	propRe   = regexp.MustCompile(`(?i)\b([a-z0-9_-]+\.[a-z0-9_.-]+)\s*=\s*("[^"]*"|[^\s;]+)`)
	parenRe  = regexp.MustCompile(`\(([^()]*)\)`)
)

// stripComments removes (possibly nested) comments and returns them joined.
func stripComments(s string) (string, string) {
	var comments []string
	for range 5 {
		found := false
		s = parenRe.ReplaceAllStringFunc(s, func(m string) string {
			found = true
			if c := strings.TrimSpace(m[1 : len(m)-1]); c != "" {
				comments = append(comments, c)
			}
			return " "
		})
		if !found {
			break
		}
	}
	return s, strings.Join(comments, " ")
}

// parseAuthResults parses "authserv-id [version]; method=result props; ...".
func parseAuthResults(v string) (string, []AuthResult) {
	parts := splitTop(v, ';')
	id, _ := stripComments(parts[0])
	idf := strings.Fields(id)
	servID := ""
	if len(idf) > 0 {
		servID = idf[0]
	}
	var out []AuthResult
	for _, p := range parts[1:] {
		bare, comment := stripComments(p)
		m := methodRe.FindStringSubmatch(bare)
		if m == nil {
			continue // e.g. "none" (no checks performed)
		}
		r := AuthResult{Method: strings.ToLower(m[1]), Result: strings.ToLower(m[2]), Comment: comment}
		for _, pm := range propRe.FindAllStringSubmatch(bare[len(m[0]):], -1) {
			if r.Props == nil {
				r.Props = map[string]string{}
			}
			r.Props[strings.ToLower(pm[1])] = strings.Trim(pm[2], `"`)
		}
		out = append(out, r)
	}
	return servID, out
}

// parseReceivedSPF turns "pass (comment) client-ip=...; envelope-from=..."
// into an spf result.
func parseReceivedSPF(v string) AuthResult {
	bare, comment := stripComments(v)
	f := strings.Fields(bare)
	r := AuthResult{Method: "spf", Comment: comment, Props: map[string]string{}}
	if len(f) > 0 {
		r.Result = strings.ToLower(f[0])
	}
	for _, kv := range strings.FieldsFunc(bare, func(c rune) bool { return c == ';' || c == ' ' || c == '\t' }) {
		if k, val, ok := strings.Cut(kv, "="); ok {
			r.Props[strings.ToLower(k)] = strings.Trim(val, `"`)
		}
	}
	return r
}

// parseTagList parses DKIM/ARC "k=v; k=v" headers, removing whitespace
// inside values (b= and bh= are folded).
func parseTagList(v string) map[string]string {
	t := map[string]string{}
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		t[strings.ToLower(strings.TrimSpace(k))] = strings.Join(strings.Fields(val), "")
	}
	return t
}

func parseDKIMSig(v string) DKIMSig {
	t := parseTagList(v)
	s := DKIMSig{Domain: strings.ToLower(t["d"]), Selector: t["s"], Algorithm: t["a"], Identity: t["i"]}
	if h := t["h"]; h != "" {
		for _, n := range strings.Split(h, ":") {
			if n = strings.TrimSpace(n); n != "" {
				s.Headers = append(s.Headers, strings.ToLower(n))
			}
		}
	}
	return s
}
