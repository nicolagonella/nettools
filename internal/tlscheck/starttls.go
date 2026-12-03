package tlscheck

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
)

// startTLS performs the plaintext part of the protocol up to the point where
// the TLS handshake must start. No bytes may be left buffered afterwards: the
// servers only speak again after the client's ClientHello.
func startTLS(conn net.Conn, proto, host, ehlo string) error {
	switch proto {
	case "smtp":
		return startSMTP(conn, ehlo)
	case "ftp":
		tp := textproto.NewConn(conn)
		if _, _, err := tp.ReadResponse(220); err != nil {
			return fmt.Errorf("saluto FTP: %w", err)
		}
		if err := tp.PrintfLine("AUTH TLS"); err != nil {
			return err
		}
		if _, msg, err := tp.ReadResponse(234); err != nil {
			return fmt.Errorf("AUTH TLS rifiutato: %s", firstNonEmpty(msg, err.Error()))
		}
		return nil
	case "imap":
		return startIMAP(conn)
	case "pop3":
		r := bufio.NewReader(conn)
		line, err := readLine(r)
		if err != nil {
			return fmt.Errorf("saluto POP3: %w", err)
		}
		if !strings.HasPrefix(line, "+OK") {
			return fmt.Errorf("saluto POP3 inatteso: %s", line)
		}
		if _, err := io.WriteString(conn, "STLS\r\n"); err != nil {
			return err
		}
		if line, err = readLine(r); err != nil {
			return fmt.Errorf("STLS: %w", err)
		}
		if !strings.HasPrefix(line, "+OK") {
			return fmt.Errorf("STLS rifiutato: %s", line)
		}
		return nil
	case "xmpp":
		return startXMPP(conn, host)
	}
	return fmt.Errorf("protocollo STARTTLS sconosciuto: %s", proto)
}

func startSMTP(conn net.Conn, ehlo string) error {
	tp := textproto.NewConn(conn)
	if _, _, err := tp.ReadResponse(220); err != nil {
		return fmt.Errorf("banner SMTP: %w", err)
	}
	if err := tp.PrintfLine("EHLO %s", ehlo); err != nil {
		return err
	}
	_, ext, err := tp.ReadResponse(250)
	if err != nil {
		return fmt.Errorf("EHLO: %w", err)
	}
	found := false
	for _, l := range strings.Split(ext, "\n") {
		if f := strings.Fields(l); len(f) > 0 && strings.EqualFold(f[0], "STARTTLS") {
			found = true
		}
	}
	if !found {
		_ = tp.PrintfLine("QUIT")
		return errors.New("il server non offre STARTTLS")
	}
	if err := tp.PrintfLine("STARTTLS"); err != nil {
		return err
	}
	if _, msg, err := tp.ReadResponse(220); err != nil {
		return fmt.Errorf("STARTTLS rifiutato: %s", firstNonEmpty(msg, err.Error()))
	}
	return nil
}

func startIMAP(conn net.Conn) error {
	r := bufio.NewReader(conn)
	line, err := readLine(r)
	if err != nil {
		return fmt.Errorf("saluto IMAP: %w", err)
	}
	if !strings.HasPrefix(line, "* OK") {
		return fmt.Errorf("saluto IMAP inatteso: %s", line)
	}
	if _, err := io.WriteString(conn, "a1 STARTTLS\r\n"); err != nil {
		return err
	}
	for range 20 {
		line, err := readLine(r)
		if err != nil {
			return fmt.Errorf("STARTTLS: %w", err)
		}
		switch {
		case strings.HasPrefix(line, "a1 OK"):
			return nil
		case strings.HasPrefix(line, "a1 "):
			return fmt.Errorf("STARTTLS rifiutato: %s", line)
		}
	}
	return errors.New("STARTTLS: risposta IMAP troppo lunga")
}

func startXMPP(conn net.Conn, host string) error {
	if _, err := fmt.Fprintf(conn, "<?xml version='1.0'?><stream:stream to='%s' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>", host); err != nil {
		return err
	}
	buf, err := readUntil(conn, "</stream:features>", "<starttls")
	if err != nil {
		return fmt.Errorf("XMPP stream: %w", err)
	}
	if !strings.Contains(buf, "<starttls") {
		return errors.New("il server XMPP non offre STARTTLS")
	}
	if !strings.Contains(buf, "</stream:features>") {
		if _, err := readUntil(conn, "</stream:features>"); err != nil {
			return fmt.Errorf("XMPP stream: %w", err)
		}
	}
	if _, err := io.WriteString(conn, "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"); err != nil {
		return err
	}
	buf, err = readUntil(conn, "<proceed", "<failure")
	if err != nil {
		return fmt.Errorf("STARTTLS: %w", err)
	}
	if !strings.Contains(buf, "<proceed") {
		return errors.New("STARTTLS rifiutato dal server XMPP")
	}
	// Consume the rest of the <proceed .../> element.
	if !strings.Contains(buf[strings.Index(buf, "<proceed"):], ">") {
		if _, err := readUntil(conn, ">"); err != nil {
			return err
		}
	}
	return nil
}

// readUntil reads byte by byte (so nothing is over-read) until one of the
// markers appears, up to 16 KB.
func readUntil(conn net.Conn, markers ...string) (string, error) {
	var sb strings.Builder
	b := make([]byte, 1)
	for sb.Len() < 16<<10 {
		if _, err := conn.Read(b); err != nil {
			return sb.String(), err
		}
		sb.WriteByte(b[0])
		for _, m := range markers {
			if strings.HasSuffix(sb.String(), m) {
				return sb.String(), nil
			}
		}
	}
	return sb.String(), errors.New("risposta troppo lunga")
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
