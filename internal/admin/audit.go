package admin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"backend/internal/audit"
	"backend/internal/auth"
	"backend/internal/platform/apperr"
	"backend/internal/platform/httpx"
	"backend/internal/store"
)

// Audit serves GET /v1/admin/audit-logs.
type Audit struct {
	db store.DBTX
}

// NewAudit returns the audit log handler.
func NewAudit(db store.DBTX) *Audit { return &Audit{db: db} }

// Routes registers the endpoint behind its policy.
func (h *Audit) Routes(r chi.Router, m auth.RouteMounter) {
	m.Mount(r, "listAuditLogs", h.list)
}

type auditEntry struct {
	ID          string          `json:"id"`
	ActorID     *uuid.UUID      `json:"actor_id"`
	Action      string          `json:"action"`
	TargetType  *string         `json:"target_type"`
	TargetID    *uuid.UUID      `json:"target_id"`
	BeforeState json.RawMessage `json:"before_state"`
	AfterState  json.RawMessage `json:"after_state"`
	Metadata    json.RawMessage `json:"metadata"`
	IPAddress   *string         `json:"ip_address"`
	UserAgent   *string         `json:"user_agent"`
	RequestID   *uuid.UUID      `json:"request_id"`
	CreatedAt   time.Time       `json:"created_at"`
}

func (h *Audit) list(w http.ResponseWriter, r *http.Request) {
	q, err := parseAuditQuery(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	page, err := audit.List(r.Context(), h.db, q)
	if errors.Is(err, audit.ErrBadCursor) {
		httpx.WriteError(w, r, apperr.Invalid("/cursor", apperr.CodeInvalidValue, "cursor is invalid"))
		return
	}
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	out := struct {
		Data       []auditEntry `json:"data"`
		NextCursor *string      `json:"next_cursor"`
	}{Data: make([]auditEntry, len(page.Entries))}
	for i, e := range page.Entries {
		var ip *string
		if e.IPAddress != nil {
			s := e.IPAddress.String()
			ip = &s
		}
		out.Data[i] = auditEntry{
			ID: e.ID.String(), ActorID: e.ActorID, Action: e.Action, TargetType: e.TargetType, TargetID: e.TargetID,
			BeforeState: nullJSON(e.BeforeState), AfterState: nullJSON(e.AfterState), Metadata: nullJSON(e.Metadata),
			IPAddress: ip, UserAgent: e.UserAgent, RequestID: e.RequestID, CreatedAt: e.CreatedAt.UTC(),
		}
	}
	if page.NextCursor != "" {
		out.NextCursor = &page.NextCursor
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func nullJSON(b json.RawMessage) json.RawMessage {
	if len(b) == 0 {
		return json.RawMessage("null")
	}
	return b
}

func parseAuditQuery(r *http.Request) (audit.Query, error) {
	v := r.URL.Query()
	var val apperr.Validator
	var q audit.Query
	parseID := func(name string) *uuid.UUID {
		if !v.Has(name) {
			return nil
		}
		id, err := uuid.Parse(v.Get(name))
		if err != nil {
			val.Add("/"+name, apperr.CodeInvalidFormat, name+" must be a UUID")
			return nil
		}
		return &id
	}
	parseTime := func(name string) *time.Time {
		if !v.Has(name) {
			return nil
		}
		t, err := time.Parse(time.RFC3339Nano, v.Get(name))
		if err != nil {
			val.Add("/"+name, apperr.CodeInvalidFormat, name+" must be an RFC 3339 date-time")
			return nil
		}
		return &t
	}
	q.ActorID = parseID("actor_id")
	q.TargetID = parseID("target_id")
	q.From = parseTime("from")
	q.To = parseTime("to")
	if q.From != nil && q.To != nil && !q.From.Before(*q.To) {
		val.Add("/to", apperr.CodeOutOfRange, "to must be after from")
	}
	if v.Has("target_type") {
		tt := v.Get("target_type")
		if !audit.IsTargetType(tt) {
			val.Add("/target_type", apperr.CodeInvalidValue, "target_type must be user, role, session or system")
		}
		q.TargetType = &tt
	}
	if v.Has("action") {
		a := v.Get("action")
		if a == "" || utf8.RuneCountInString(a) > 150 {
			val.Add("/action", apperr.CodeInvalidValue, "action must be 1 to 150 characters")
		}
		q.Action = &a
	}
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > audit.MaxPageSize {
			val.Add("/limit", apperr.CodeOutOfRange, "limit must be between 1 and 100")
		}
		q.Limit = n
	}
	q.Cursor = v.Get("cursor")
	return q, val.Err()
}
