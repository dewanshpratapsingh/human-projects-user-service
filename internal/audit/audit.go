// Package audit records security-relevant changes. Every record is written
// in the transaction of the change it describes, so a change and its audit
// row commit or roll back together. Rows are append-only (database
// trigger and grants).
//
// before_state, after_state and metadata are restricted to an explicit
// field allowlist per target type: an event with any other field is
// refused (and so is the change), which keeps secrets — password hashes,
// tokens, MFA material — out of the log by construction.
package audit

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"backend/internal/platform/database"
	"backend/internal/platform/httpx"
	"backend/internal/store"
)

// Target types (contract: AuditLog.target_type).
const (
	TargetUser    = "user"
	TargetRole    = "role"
	TargetSession = "session"
	TargetSystem  = "system"
)

// Fields is a flat set of allowlisted values: string, bool, integers,
// []string, time.Time or nil.
type Fields map[string]any

// Event is one audited change.
type Event struct {
	Action     string     // dotted, e.g. "user.roles.replaced"
	Actor      *uuid.UUID // nil = the authenticated caller from ctx, if any
	TargetType string
	TargetID   *uuid.UUID
	Before     Fields
	After      Fields
	Metadata   Fields
}

// Errors.
var (
	ErrInvalidEvent     = errors.New("audit: invalid event")
	ErrNotInTransaction = errors.New("audit: must be recorded inside the change's transaction")
)

// stateFields are the before/after fields allowed per target type.
var stateFields = map[string][]string{
	TargetUser:    {"email", "full_name", "status", "email_verified", "roles"},
	TargetRole:    {"name", "description", "is_system", "scopes"},
	TargetSession: {"client_type", "device_name"},
	TargetSystem:  {},
}

// metadataFields are allowed in metadata for any target.
var metadataFields = []string{"reason", "family_id", "sessions_revoked", "self_service", "remaining", "kind", "attempts"}

// AllowedFields lists every allowlisted field name (for tests).
func AllowedFields() []string {
	var out []string
	for _, fs := range stateFields {
		out = append(out, fs...)
	}
	return append(out, metadataFields...)
}

var actionRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)

type actorKey struct{}
type userAgentKey struct{}

// WithActor records the authenticated caller in ctx (authentication
// middleware). Events without an explicit Actor use it.
func WithActor(ctx context.Context, id uuid.UUID) context.Context {
	return context.WithValue(ctx, actorKey{}, id)
}

// WithUserAgent records the request's User-Agent for audit rows.
func WithUserAgent(ctx context.Context, ua string) context.Context {
	return context.WithValue(ctx, userAgentKey{}, ua)
}

// Sanitize validates e against the allowlists and returns the row to
// insert, without request metadata.
func Sanitize(e Event) (store.InsertAuditLogParams, error) {
	if !actionRe.MatchString(e.Action) || len(e.Action) > 150 {
		return store.InsertAuditLogParams{}, fmt.Errorf("%w: action %q", ErrInvalidEvent, e.Action)
	}
	allowed, ok := stateFields[e.TargetType]
	if !ok {
		return store.InsertAuditLogParams{}, fmt.Errorf("%w: target type %q", ErrInvalidEvent, e.TargetType)
	}
	before, err := encode(e.Before, allowed, "before_state")
	if err != nil {
		return store.InsertAuditLogParams{}, err
	}
	after, err := encode(e.After, allowed, "after_state")
	if err != nil {
		return store.InsertAuditLogParams{}, err
	}
	meta, err := encode(e.Metadata, metadataFields, "metadata")
	if err != nil {
		return store.InsertAuditLogParams{}, err
	}
	tt := e.TargetType
	return store.InsertAuditLogParams{
		ID: uuid.Must(uuid.NewV7()), ActorID: e.Actor, Action: e.Action,
		TargetType: &tt, TargetID: e.TargetID, BeforeState: before, AfterState: after, Metadata: meta,
	}, nil
}

func encode(f Fields, allowed []string, where string) (json.RawMessage, error) {
	if f == nil {
		return nil, nil
	}
	for k, v := range f {
		if !slices.Contains(allowed, k) {
			return nil, fmt.Errorf("%w: %s field %q is not allowlisted", ErrInvalidEvent, where, k)
		}
		switch x := v.(type) {
		case nil, string, bool, int, int32, int64, []string:
		case time.Time:
			f[k] = x.UTC().Format(time.RFC3339Nano)
		default:
			return nil, fmt.Errorf("%w: %s field %q has unsupported type %T", ErrInvalidEvent, where, k, v)
		}
	}
	b, err := json.Marshal(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidEvent, err)
	}
	return b, nil
}

// Record writes e with the request's metadata (request id, client IP,
// user agent, authenticated actor) taken from ctx. ctx must come from
// database.WithTx and db must be that transaction.
func Record(ctx context.Context, db store.DBTX, e Event) error {
	if !database.InTx(ctx) {
		return ErrNotInTransaction
	}
	if e.Actor == nil {
		if id, ok := ctx.Value(actorKey{}).(uuid.UUID); ok {
			e.Actor = &id
		}
	}
	row, err := Sanitize(e)
	if err != nil {
		return err
	}
	if id, err := uuid.Parse(httpx.RequestID(ctx)); err == nil {
		row.RequestID = &id
	}
	if ip := httpx.ClientIPFromContext(ctx); ip.IsValid() {
		row.IPAddress = &ip
	}
	if ua, _ := ctx.Value(userAgentKey{}).(string); ua != "" {
		ua = cleanUA(ua)
		row.UserAgent = &ua
	}
	if err := store.New(db).InsertAuditLog(ctx, row); err != nil {
		return fmt.Errorf("audit: insert %s: %w", e.Action, err)
	}
	return nil
}

// cleanUA drops control characters and caps the length (512 bytes).
func cleanUA(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == unicode.ReplacementChar {
			return -1
		}
		return r
	}, s)
	for len(s) > 512 {
		_, size := lastRune(s)
		s = s[:len(s)-size]
	}
	return strings.TrimSpace(s)
}

func lastRune(s string) (rune, int) {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i]&0xC0 != 0x80 {
			return rune(s[i]), len(s) - i
		}
	}
	return 0, 1
}

// ---------------------------------------------------------------- reading

// Entry is a stored audit row.
type Entry = store.AuditLog

// Query filters the audit log. Limit 0 means DefaultPageSize.
type Query struct {
	ActorID    *uuid.UUID
	TargetType *string
	TargetID   *uuid.UUID
	Action     *string
	From, To   *time.Time
	Cursor     string
	Limit      int
}

// Page sizes from the API contract.
const (
	DefaultPageSize = 20
	MaxPageSize     = 100
)

// Page is one page of entries, newest first.
type Page struct {
	Entries    []Entry
	NextCursor string
}

type cursor struct {
	At time.Time `json:"t"`
	ID uuid.UUID `json:"i"`
}

// ErrBadCursor means the cursor is not one this server issued.
var ErrBadCursor = errors.New("audit: invalid cursor")

// List returns one page of the audit log, newest first (keyset on
// created_at, id). Validation of the query is the caller's job.
func List(ctx context.Context, db store.DBTX, q Query) (Page, error) {
	limit := q.Limit
	if limit == 0 {
		limit = DefaultPageSize
	}
	p := store.ListAuditLogsParams{
		ActorID: q.ActorID, TargetType: q.TargetType, TargetID: q.TargetID, Action: q.Action,
		FromTime: q.From, ToTime: q.To, PageSize: int32(limit + 1),
	}
	if q.Cursor != "" {
		c, ok := decodeCursor(q.Cursor)
		if !ok {
			return Page{}, ErrBadCursor
		}
		p.CursorCreatedAt, p.CursorID = &c.At, &c.ID
	}
	rows, err := store.New(db).ListAuditLogs(ctx, p)
	if err != nil {
		return Page{}, fmt.Errorf("audit: list: %w", err)
	}
	page := Page{Entries: rows}
	if len(rows) > limit {
		page.Entries = rows[:limit]
		last := page.Entries[limit-1]
		page.NextCursor = encodeCursor(cursor{At: last.CreatedAt, ID: last.ID})
	}
	return page, nil
}

func encodeCursor(c cursor) string {
	b, _ := json.Marshal(c)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (cursor, bool) {
	if len(s) > 512 {
		return cursor{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return cursor{}, false
	}
	var c cursor
	if json.Unmarshal(b, &c) != nil || c.ID == uuid.Nil || c.At.IsZero() {
		return cursor{}, false
	}
	return c, true
}

// IsTargetType reports whether s is a known target type.
func IsTargetType(s string) bool { _, ok := stateFields[s]; return ok }
