package outbox_test

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"backend/internal/outbox"
)

// fakeSMTP is a minimal plaintext SMTP server that records one message per
// session and can answer RCPT with a chosen code.
type fakeSMTP struct {
	ln       net.Listener
	mu       sync.Mutex
	data     []string
	rcptCode string
}

func startSMTP(t *testing.T) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &fakeSMTP{ln: ln, rcptCode: "250"}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *fakeSMTP) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	say := func(l string) { _, _ = c.Write([]byte(l + "\r\n")) }
	say("220 fake ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.ToUpper(strings.TrimSpace(line))
		switch {
		case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
			say("250 fake")
		case strings.HasPrefix(cmd, "MAIL FROM"):
			say("250 ok")
		case strings.HasPrefix(cmd, "RCPT TO"):
			s.mu.Lock()
			code := s.rcptCode
			s.mu.Unlock()
			say(code + " rcpt")
		case cmd == "DATA":
			say("354 go ahead")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			s.mu.Lock()
			s.data = append(s.data, b.String())
			s.mu.Unlock()
			say("250 queued")
		case cmd == "QUIT":
			say("221 bye")
			return
		default:
			say("502 unknown")
		}
	}
}

func TestSMTPSender(t *testing.T) {
	srv := startSMTP(t)
	host, port, _ := net.SplitHostPort(srv.ln.Addr().String())
	sender, err := outbox.NewSMTPSender(outbox.SMTPConfig{
		Host: host, Port: port, From: "Backend <no-reply@example.test>", TLS: outbox.TLSNone, Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	e := outbox.Email{To: "user@example.test", Subject: "Reset your password", Text: "Hello\n.leading dot\nbye"}
	if err := sender.Send(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	got := srv.data[0]
	srv.mu.Unlock()
	for _, want := range []string{"To: user@example.test", "Subject: Reset your password", `From: "Backend" <no-reply@example.test>`,
		"Content-Type: text/plain; charset=UTF-8", "Message-Id: <", "..leading dot"} {
		if !strings.Contains(got, want) {
			t.Fatalf("message missing %q:\n%s", want, got)
		}
	}

	// Header injection through any field is refused before connecting.
	for _, bad := range []outbox.Email{
		{To: "a@example.test\r\nBcc: victim@example.test", Subject: "x", Text: "x"},
		{To: "a@example.test", Subject: "x\r\nBcc: victim@example.test", Text: "x"},
		{To: "not an address", Subject: "x", Text: "x"},
	} {
		if err := sender.Send(context.Background(), bad); !outbox.IsPermanent(err) {
			t.Errorf("%q: want permanent error, got %v", bad.To+"|"+bad.Subject, err)
		}
	}

	// 5xx recipient rejection is permanent; 4xx is temporary.
	srv.mu.Lock()
	srv.rcptCode = "550"
	srv.mu.Unlock()
	if err := sender.Send(context.Background(), e); !outbox.IsPermanent(err) {
		t.Errorf("550: %v", err)
	}
	srv.mu.Lock()
	srv.rcptCode = "451"
	srv.mu.Unlock()
	if err := sender.Send(context.Background(), e); err == nil || outbox.IsPermanent(err) {
		t.Errorf("451: %v", err)
	}

	// An unreachable server is a temporary failure within the timeout.
	dead, _ := outbox.NewSMTPSender(outbox.SMTPConfig{Host: "127.0.0.1", Port: "1", From: "a@example.test", TLS: outbox.TLSNone, Timeout: time.Second})
	start := time.Now()
	if err := dead.Send(context.Background(), e); err == nil || outbox.IsPermanent(err) || time.Since(start) > 3*time.Second {
		t.Errorf("unreachable: %v after %v", err, time.Since(start))
	}
	if _, err := outbox.NewSMTPSender(outbox.SMTPConfig{Host: host, Port: port, From: "bad\r\nfrom"}); err == nil {
		t.Error("bad From accepted")
	}
	_ = errors.New
}
