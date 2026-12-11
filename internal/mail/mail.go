// Package mail defines the transactional e-mails the application sends.
// Messages are handed to a Mailer inside the transaction of the change
// that causes them; Stage 18's outbox implementation stores them in that
// transaction and delivers them afterwards, so a rolled-back change never
// sends mail and a committed one always does.
package mail

import (
	"context"
	"log/slog"
	"sync"

	"backend/internal/store"
)

// Kind is a message template.
type Kind string

// Message kinds.
const (
	KindVerifyEmail   Kind = "verify_email"   // link with Token
	KindAccountExists Kind = "account_exists" // signup for a registered address
	KindPasswordReset Kind = "password_reset" // link with Token
)

// Message is one e-mail. Token is the raw one-time token for the link; it
// exists only here and in the encrypted outbox payload, never in logs.
type Message struct {
	Kind  Kind
	To    string
	Token string
}

// Mailer accepts messages inside the caller's transaction (tx).
type Mailer interface {
	Send(ctx context.Context, tx store.DBTX, m Message) error
}

// Discard drops messages with a warning (no token or address logged).
// Used until the outbox is configured.
type Discard struct{ Log *slog.Logger }

// Send implements Mailer.
func (d Discard) Send(ctx context.Context, _ store.DBTX, m Message) error {
	d.Log.WarnContext(ctx, "e-mail delivery not configured; message dropped", slog.String("kind", string(m.Kind)))
	return nil
}

// Capture records messages in memory, for tests.
type Capture struct {
	mu   sync.Mutex
	msgs []Message
}

// Send implements Mailer.
func (c *Capture) Send(_ context.Context, _ store.DBTX, m Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.msgs = append(c.msgs, m)
	return nil
}

// All returns every captured message.
func (c *Capture) All() []Message {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]Message(nil), c.msgs...)
}

// Last returns the newest message of kind sent to to.
func (c *Capture) Last(kind Kind, to string) (Message, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := len(c.msgs) - 1; i >= 0; i-- {
		if c.msgs[i].Kind == kind && c.msgs[i].To == to {
			return c.msgs[i], true
		}
	}
	return Message{}, false
}

// Count returns how many messages of kind were sent to to.
func (c *Capture) Count(kind Kind, to string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, m := range c.msgs {
		if m.Kind == kind && m.To == to {
			n++
		}
	}
	return n
}
