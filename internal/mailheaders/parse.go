// Package mailheaders analyses the headers of an e-mail pasted by the user:
// summary fields, Received hops with delays, Authentication-Results, DKIM and
// ARC signatures, SPF/DKIM alignment with the From domain and antispam
// verdicts. It does no network access by itself.
package mailheaders

import (
	"errors"
	"mime"
	"net/mail"
	"net/textproto"
	"strings"
)

// Field is one header in message order, unfolded.
type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// maxFields bounds the work done on pathological input.
const maxFields = 2000

// ParseFields extracts the header block of a pasted message. It tolerates
// CRLF or LF, a leading mbox "From " line, leading blank lines, a body after
// the headers and lines that are not headers (they are skipped).
func ParseFields(raw string) ([]Field, error) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	raw = strings.TrimLeft(raw, " \t\n")
	if strings.HasPrefix(raw, "From ") {
		if _, rest, ok := strings.Cut(raw, "\n"); ok {
			raw = rest
		}
	}
	var out []Field
	for line := range strings.SplitSeq(raw, "\n") {
		if strings.TrimSpace(line) == "" {
			if len(out) > 0 {
				break // end of the header block: the body follows
			}
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if len(out) > 0 {
				f := &out[len(out)-1]
				f.Value = strings.TrimSpace(f.Value + " " + strings.TrimSpace(line))
			}
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || !validName(name) {
			continue
		}
		if len(out) == maxFields {
			break
		}
		out = append(out, Field{Name: name, Value: strings.TrimSpace(value)})
	}
	if len(out) == 0 {
		return nil, errors.New("nessun header riconosciuto: incolla gli header completi del messaggio (es. \"Mostra originale\" in Gmail)")
	}
	return out, nil
}

func validName(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 32 || c >= 127 {
			return false
		}
	}
	return true
}

// mailHeader builds a net/mail Header (canonical keys, original order of
// repeated fields) to reuse its address and date parsing.
func mailHeader(fields []Field) mail.Header {
	h := mail.Header{}
	for _, f := range fields {
		k := textproto.CanonicalMIMEHeaderKey(f.Name)
		h[k] = append(h[k], f.Value)
	}
	return h
}

var wordDecoder = &mime.WordDecoder{}

// decode decodes RFC 2047 encoded words, leaving the text as is when the
// charset is unknown.
func decode(s string) string {
	if d, err := wordDecoder.DecodeHeader(s); err == nil {
		return d
	}
	return s
}

// addrDomain returns the lowercase domain of the first address in v.
func addrDomain(v string) string {
	addr := v
	if a, err := mail.ParseAddress(v); err == nil {
		addr = a.Address
	} else if i, j := strings.LastIndexByte(v, '<'), strings.LastIndexByte(v, '>'); i >= 0 && j > i {
		addr = v[i+1 : j]
	}
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return ""
	}
	return strings.ToLower(strings.Trim(strings.TrimSpace(addr[at+1:]), ">. "))
}
