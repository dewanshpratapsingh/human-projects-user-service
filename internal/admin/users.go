// Package admin serves the administration API under /v1/admin. Scope and
// MFA requirements come from the route policies; this package adds the
// rules that depend on the target (management boundary, If-Match) and
// rechecks authorization inside every mutation transaction.
package admin

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"backend/internal/auth"
	"backend/internal/middleware"
	"backend/internal/platform/apperr"
	"backend/internal/platform/httpx"
	"backend/internal/rbac"
	"backend/internal/user"
)

// Users serves /v1/admin/users.
type Users struct {
	svc      *user.Service
	maxBytes int64
}

// NewUsers returns the admin users handler.
func NewUsers(svc *user.Service, maxBodyBytes int64) *Users {
	return &Users{svc: svc, maxBytes: maxBodyBytes}
}

// Routes registers the endpoints behind their policies.
func (h *Users) Routes(r chi.Router, m auth.RouteMounter) {
	m.Mount(r, "listUsers", h.list)
	m.Mount(r, "getUser", h.get)
	m.Mount(r, "updateUser", h.update)
	m.Mount(r, "deleteUser", h.delete)
}

// ---------------------------------------------------------------- DTOs

type roleSummary struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type adminUser struct {
	ID            string        `json:"id"`
	Email         string        `json:"email"`
	FullName      string        `json:"full_name"`
	Status        string        `json:"status"`
	EmailVerified bool          `json:"email_verified"`
	MFAEnabled    bool          `json:"mfa_enabled"`
	Roles         []roleSummary `json:"roles"`
	CreatedAt     time.Time     `json:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at"`
	DeletedAt     *time.Time    `json:"deleted_at"`
}

type adminUserList struct {
	Data       []adminUser `json:"data"`
	NextCursor *string     `json:"next_cursor"`
}

type updateUserRequest struct {
	FullName *string      `json:"full_name"`
	Status   *user.Status `json:"status"`
}

func toAdminUser(u user.WithRoles) adminUser {
	roles := make([]roleSummary, len(u.Roles))
	for i, r := range u.Roles {
		roles[i] = roleSummary{ID: r.ID.String(), Name: r.Name}
	}
	out := adminUser{
		ID: u.ID.String(), Email: u.Email, FullName: u.FullName, Status: string(u.Status),
		EmailVerified: u.EmailVerified(), MFAEnabled: u.MFAEnabled, Roles: roles,
		CreatedAt: u.CreatedAt.UTC(), UpdatedAt: u.UpdatedAt.UTC(),
	}
	if u.DeletedAt != nil {
		t := u.DeletedAt.UTC()
		out.DeletedAt = &t
	}
	return out
}

// ---------------------------------------------------------------- handlers

func (h *Users) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var v apperr.Validator
	p := user.ListParams{Sort: user.Sort(q.Get("sort")), Cursor: q.Get("cursor")}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil {
			v.Add("/limit", apperr.CodeInvalidFormat, "limit must be an integer")
		} else if n < 1 {
			v.Add("/limit", apperr.CodeOutOfRange, "limit must be between 1 and 100")
		} else {
			p.Limit = n
		}
	}
	if q.Has("status") {
		st := user.Status(q.Get("status"))
		p.Status = &st
	}
	if q.Has("role") {
		role := q.Get("role")
		p.Role = &role
	}
	if q.Has("q") {
		s := q.Get("q")
		p.Query = &s
	}
	if err := v.Err(); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	page, err := h.svc.List(r.Context(), p)
	if err != nil {
		writeError(w, r, err)
		return
	}
	out := adminUserList{Data: make([]adminUser, len(page.Users))}
	for i, u := range page.Users {
		out.Data[i] = toAdminUser(u)
	}
	if page.NextCursor != "" {
		out.NextCursor = &page.NextCursor
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h *Users) get(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	u, err := h.svc.GetWithRoles(r.Context(), id)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeUser(w, u)
}

func (h *Users) update(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	versions, err := httpx.IfMatchVersions(r)
	if err != nil {
		httpx.WritePreconditionRequired(w, r)
		return
	}
	var req updateUserRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	expected, err := h.pickVersion(r.Context(), id, versions)
	if err != nil {
		writeError(w, r, err)
		return
	}
	actor := principal(r).UserID
	u, err := h.svc.AdminUpdateWithin(r.Context(), id, expected,
		user.AdminUpdateInput{FullName: req.FullName, Status: req.Status},
		func(ctx context.Context, tx pgx.Tx) error {
			if err := rbac.RecheckTx(ctx, tx, actor, rbac.UsersWrite); err != nil {
				return err
			}
			return rbac.CheckCanManage(ctx, tx, actor, id)
		})
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeUser(w, u)
}

func (h *Users) delete(w http.ResponseWriter, r *http.Request) {
	id, ok := userID(w, r)
	if !ok {
		return
	}
	actor := principal(r).UserID
	err := h.svc.DeleteWithin(r.Context(), id, func(ctx context.Context, tx pgx.Tx) error {
		if err := rbac.RecheckTx(ctx, tx, actor, rbac.UsersDelete); err != nil {
			return err
		}
		return rbac.CheckCanManage(ctx, tx, actor, id)
	})
	if err != nil {
		writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// pickVersion chooses the expected row version from If-Match. With one
// tag it is that tag; with several, the one equal to the current version
// if present (If-Match matches if any tag does). The service compares it
// again under the row lock, so a change in between still conflicts.
func (h *Users) pickVersion(ctx context.Context, id uuid.UUID, versions []int64) (int64, error) {
	switch len(versions) {
	case 0:
		return 0, user.ErrVersionConflict // only weak or foreign tags
	case 1:
		return versions[0], nil
	}
	cur, err := h.svc.Get(ctx, id)
	if err != nil {
		return 0, err
	}
	if slices.Contains(versions, cur.RowVersion) {
		return cur.RowVersion, nil
	}
	return 0, user.ErrVersionConflict
}

// ---------------------------------------------------------------- helpers

func principal(r *http.Request) auth.Principal {
	p, _ := auth.PrincipalFrom(r.Context())
	return p
}

// userID parses the path id. A malformed id is reported like an unknown one.
func userID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(chi.URLParam(r, "userId"))
	if err != nil {
		writeError(w, r, user.ErrNotFound)
		return uuid.Nil, false
	}
	return id, true
}

func writeUser(w http.ResponseWriter, u user.WithRoles) {
	w.Header().Set("ETag", httpx.ETag(u.RowVersion))
	httpx.WriteJSON(w, http.StatusOK, toAdminUser(u))
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, user.ErrNotFound):
		httpx.WriteProblem(w, r, http.StatusNotFound, httpx.CodeUserNotFound, "User not found", "")
	case errors.Is(err, user.ErrVersionConflict):
		httpx.WriteProblem(w, r, http.StatusPreconditionFailed, httpx.CodeUserVersionConflict,
			"The user was changed by someone else", "read the user again and retry with its current ETag")
	case errors.Is(err, user.ErrLastSuperAdmin):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeLastSuperAdmin,
			"The last active super administrator cannot be removed", "")
	case errors.Is(err, rbac.ErrInsufficientScope), errors.Is(err, rbac.ErrSubjectInactive),
		errors.Is(err, rbac.ErrResourceForbidden), errors.Is(err, rbac.ErrMFARequired):
		middleware.WriteAuthzError(w, r, err)
	default:
		httpx.WriteError(w, r, err)
	}
}
