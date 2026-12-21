// Package outbox delivers transactional e-mail reliably. Messages are
// stored in outbox_emails inside the transaction of the change that causes
// them (so a rolled-back change never sends mail and a committed one
// always does), with the payload — which holds one-time tokens — AES-GCM
// encrypted. Workers claim due rows with FOR UPDATE SKIP LOCKED under a
// lease, send them, and retry with exponential backoff until a maximum
// number of attempts, after which the row is dead-lettered.
package outbox

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"backend/internal/mail"
	"backend/internal/mfa"
	"backend/internal/platform/database"
	"backend/internal/store"
)

// ErrNotInTransaction: enqueueing outside the change's transaction could
// send mail for a change that then fails.
var ErrNotInTransaction = errors.New("outbox: must be enqueued inside the change's transaction")

// payload is the encrypted part of a row.
type payload struct {
	Kind  mail.Kind `json:"k"`
	To    string    `json:"t"`
	Token string    `json:"o,omitempty"`
}

// Mailer implements mail.Mailer by writing to the outbox.
type Mailer struct {
	keys *mfa.Keyring
	now  func() time.Time
}

// NewMailer returns the outbox mailer.
func NewMailer(keys *mfa.Keyring) *Mailer { return &Mailer{keys: keys, now: time.Now} }

// Send stores m for delivery in the caller's transaction. A message with
// the same deduplication key is stored only once (retried requests).
func (m *Mailer) Send(ctx context.Context, tx store.DBTX, msg mail.Message) error {
	if !database.InTx(ctx) {
		return ErrNotInTransaction
	}
	id := uuid.Must(uuid.NewV7())
	plain, err := json.Marshal(payload{Kind: msg.Kind, To: msg.To, Token: msg.Token})
	if err != nil {
		return fmt.Errorf("outbox: encode: %w", err)
	}
	sealed, ver, err := m.keys.Seal(plain, aad(id))
	if err != nil {
		return fmt.Errorf("outbox: seal: %w", err)
	}
	if _, err := store.New(tx).EnqueueEmail(ctx, store.EnqueueEmailParams{
		ID: id, EventType: string(msg.Kind), DedupKey: dedupKey(msg, m.now()), Recipient: msg.To,
		EncryptedPayload: sealed, EncryptionKeyVersion: int32(ver),
	}); err != nil {
		return fmt.Errorf("outbox: enqueue: %w", err)
	}
	return nil
}

// dedupKey identifies a message so retries of the same request do not send
// it twice. Token-bearing messages are unique per token. "Account exists"
// notices are limited to one per address per hour, so repeated signups
// cannot be used to flood someone's inbox.
func dedupKey(m mail.Message, now time.Time) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(m.To)))
	h.Write([]byte{0})
	if m.Token != "" {
		h.Write([]byte(m.Token))
	} else {
		h.Write([]byte(now.UTC().Format("2006-01-02T15")))
	}
	return string(m.Kind) + ":" + hex.EncodeToString(h.Sum(nil))
}

// aad binds a payload to its row.
func aad(id uuid.UUID) []byte { return append([]byte("outbox:"), id[:]...) }
