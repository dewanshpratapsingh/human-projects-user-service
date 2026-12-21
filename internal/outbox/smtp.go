package outbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	netmail "net/mail"
	"net/smtp"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// TLS modes for SMTP.
const (
	TLSStartTLS = "starttls" // port 587: upgrade required
	TLSImplicit = "implicit" // port 465
	TLSNone     = "none"     // development only (config forbids it when deployed)
)

// SMTPConfig configures the SMTP sender.
type SMTPConfig struct {
	Host     string
	Port     string
	Username string // empty = no authentication
	Password string
	From     string // "Name <address>"
	TLS      string
	Timeout  time.Duration
}

// SMTPSender delivers through an SMTP relay or provider.
type SMTPSender struct {
	cfg      SMTPConfig
	from     *netmail.Address
	msgIDDom string
}

// NewSMTPSender validates cfg and returns a sender. It does not connect.
func NewSMTPSender(cfg SMTPConfig) (*SMTPSender, error) {
	if strings.ContainsAny(cfg.From, "\r\n") {
		return nil, errors.New("outbox: MAIL_FROM must be a single line")
	}
	from, err := netmail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("outbox: MAIL_FROM: %w", err)
	}
	switch cfg.TLS {
	case TLSStartTLS, TLSImplicit, TLSNone:
	case "":
		cfg.TLS = TLSStartTLS
	default:
		return nil, fmt.Errorf("outbox: unknown SMTP TLS mode %q", cfg.TLS)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	dom := from.Address[strings.LastIndex(from.Address, "@")+1:]
	return &SMTPSender{cfg: cfg, from: from, msgIDDom: dom}, nil
}

// Send implements Sender. Invalid input and 5xx replies are permanent;
// network errors and 4xx replies are temporary.
func (s *SMTPSender) Send(ctx context.Context, e Email) error {
	if strings.ContainsAny(e.To+e.Subject, "\r\n") {
		return Permanent(errors.New("header contains a line break"))
	}
	to, err := netmail.ParseAddress(e.To)
	if err != nil || to.Name != "" {
		return Permanent(errors.New("invalid recipient address"))
	}
	msg, err := s.build(to, e)
	if err != nil {
		return Permanent(err)
	}

	deadline := time.Now().Add(s.cfg.Timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	addr := net.JoinHostPort(s.cfg.Host, s.cfg.Port)
	dialer := &net.Dialer{Deadline: deadline}
	var conn net.Conn
	if s.cfg.TLS == TLSImplicit {
		td := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12}}
		conn, err = td.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp: connect: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	c, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		return classify("greeting", err)
	}
	defer c.Close()
	if s.cfg.TLS == TLSStartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("smtp: server does not offer STARTTLS")
		}
		if err := c.StartTLS(&tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12}); err != nil {
			return classify("starttls", err)
		}
	}
	if s.cfg.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)); err != nil {
			return classify("auth", err)
		}
	}
	if err := c.Mail(s.from.Address); err != nil {
		return classify("mail from", err)
	}
	if err := c.Rcpt(to.Address); err != nil {
		return classify("rcpt", err)
	}
	wc, err := c.Data()
	if err != nil {
		return classify("data", err)
	}
	if _, err := wc.Write(msg); err != nil {
		return classify("data", err)
	}
	if err := wc.Close(); err != nil {
		return classify("data end", err)
	}
	_ = c.Quit()
	return nil
}

func (s *SMTPSender) build(to *netmail.Address, e Email) ([]byte, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	h := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	h("From", s.from.String())
	h("To", to.Address)
	h("Subject", mime.QEncoding.Encode("utf-8", e.Subject))
	h("Date", time.Now().UTC().Format(time.RFC1123Z))
	h("Message-Id", "<"+hex.EncodeToString(id)+"@"+s.msgIDDom+">")
	h("MIME-Version", "1.0")
	h("Content-Type", "text/plain; charset=UTF-8")
	h("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	if _, err := qp.Write([]byte(strings.ReplaceAll(e.Text, "\n", "\r\n"))); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// classify marks 5xx SMTP replies permanent.
func classify(stage string, err error) error {
	var te *textproto.Error
	if errors.As(err, &te) && te.Code >= 500 && te.Code < 600 {
		return Permanent(fmt.Errorf("smtp %s: %d %s", stage, te.Code, te.Msg))
	}
	return fmt.Errorf("smtp %s: %w", stage, err)
}

// ---------------------------------------------------------------- development

// FileSender writes each e-mail to dir as a .eml file, for local
// development without a mail server. The files contain live tokens;
// config forbids this sender in deployed environments.
type FileSender struct{ Dir string }

// Send implements Sender.
func (f FileSender) Send(_ context.Context, e Email) error {
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	name := time.Now().UTC().Format("20060102T150405.000000000") + ".eml"
	body := "To: " + e.To + "\r\nSubject: " + e.Subject + "\r\n\r\n" + e.Text
	return os.WriteFile(filepath.Join(f.Dir, name), []byte(body), 0o600)
}
