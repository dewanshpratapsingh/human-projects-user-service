// Package account serves the self-service API under /v1/users/me: the
// caller's profile, password, sessions and account deletion. Every
// operation acts on the authenticated principal only; no handler accepts
// a user id, so one user can never address another's account.
package account

import (
	"errors"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"backend/internal/auth"
	"backend/internal/mfa"
	"backend/internal/middleware"
	"backend/internal/platform/httpx"
	"backend/internal/rbac"
	"backend/internal/user"
)

// Handler serves /v1/users/me.
type Handler struct {
	users        *user.Service
	auth         *auth.Service
	mfa          *mfa.Service
	clearCookies func(http.ResponseWriter)
	maxBytes     int64
}

// NewHandler returns the self-service handler. clearCookies expires the
// web session cookies when the caller's own session ends.
func NewHandler(users *user.Service, authSvc *auth.Service, mfaSvc *mfa.Service, clearCookies func(http.ResponseWriter), maxBodyBytes int64) *Handler {
	return &Handler{users: users, auth: authSvc, mfa: mfaSvc, clearCookies: clearCookies, maxBytes: maxBodyBytes}
}

// Routes registers the endpoints behind their policies.
func (h *Handler) Routes(r chi.Router, m auth.RouteMounter) {
	m.Mount(r, "getMe", h.getMe)
	m.Mount(r, "updateMe", h.updateMe)
	m.Mount(r, "deleteMe", h.deleteMe)
	m.Mount(r, "changeMyPassword", h.changePassword)
	m.Mount(r, "listMySessions", h.listSessions)
	m.Mount(r, "revokeMySession", h.revokeSession)
	m.Mount(r, "beginTotpEnrollment", h.beginTOTP)
	m.Mount(r, "activateTotp", h.activateTOTP)
	m.Mount(r, "rotateRecoveryCodes", h.rotateCodes)
	m.Mount(r, "disableTotp", h.disableTOTP)
}

// ---------------------------------------------------------------- DTOs

type userResponse struct {
	ID            string    `json:"id"`
	Email         string    `json:"email"`
	FullName      string    `json:"full_name"`
	Status        string    `json:"status"`
	EmailVerified bool      `json:"email_verified"`
	MFAEnabled    bool      `json:"mfa_enabled"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func toUserResponse(p user.Profile) userResponse {
	return userResponse{
		ID: p.ID.String(), Email: p.Email, FullName: p.FullName, Status: string(p.Status),
		EmailVerified: p.EmailVerified(), MFAEnabled: p.MFAEnabled,
		CreatedAt: p.CreatedAt.UTC(), UpdatedAt: p.UpdatedAt.UTC(),
	}
}

type updateMeRequest struct {
	FullName *string `json:"full_name"`
}

type reauthRequest struct {
	CurrentPassword string `json:"current_password"`
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type sessionResponse struct {
	ID         string    `json:"id"`
	ClientType string    `json:"client_type"`
	DeviceName *string   `json:"device_name"`
	UserAgent  *string   `json:"user_agent"`
	IPAddress  *string   `json:"ip_address"`
	CreatedAt  time.Time `json:"created_at"`
	LastUsedAt time.Time `json:"last_used_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	Current    bool      `json:"current"`
}

type sessionList struct {
	Data []sessionResponse `json:"data"`
}

// ---------------------------------------------------------------- handlers

func (h *Handler) getMe(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	prof, err := h.users.GetProfile(r.Context(), p.UserID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeProfile(w, prof)
}

func (h *Handler) updateMe(w http.ResponseWriter, r *http.Request) {
	var req updateMeRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	p := principal(r)
	if _, err := h.users.UpdateProfile(r.Context(), p.UserID, user.UpdateProfileInput{FullName: req.FullName}); err != nil {
		h.writeError(w, r, err)
		return
	}
	prof, err := h.users.GetProfile(r.Context(), p.UserID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	writeProfile(w, prof)
}

func (h *Handler) deleteMe(w http.ResponseWriter, r *http.Request) {
	var req reauthRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.auth.DeleteAccount(r.Context(), principal(r).UserID, req.CurrentPassword); err != nil {
		h.writeError(w, r, err)
		return
	}
	h.clearCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request) {
	var req changePasswordRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	err := h.auth.ChangePassword(r.Context(), auth.ChangePasswordInput{
		UserID: principal(r).UserID, CurrentPassword: req.CurrentPassword, NewPassword: req.NewPassword,
	})
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	h.clearCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listSessions(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	infos, err := h.auth.Sessions().ListSessions(r.Context(), p.UserID, p.SessionID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	out := sessionList{Data: make([]sessionResponse, 0, len(infos))}
	for _, s := range infos {
		out.Data = append(out.Data, sessionResponse{
			ID: s.ID.String(), ClientType: string(s.ClientType), DeviceName: s.DeviceName,
			UserAgent: s.UserAgent, IPAddress: s.IP, CreatedAt: s.CreatedAt.UTC(),
			LastUsedAt: s.LastUsedAt.UTC(), ExpiresAt: s.ExpiresAt.UTC(), Current: s.Current,
		})
	}
	httpx.WriteJSON(w, http.StatusOK, out)
}

func (h *Handler) revokeSession(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	// A malformed id is reported like an unknown one.
	id, err := uuid.Parse(chi.URLParam(r, "sessionId"))
	if err != nil {
		h.writeError(w, r, auth.ErrSessionNotFound)
		return
	}
	if err := h.auth.Sessions().RevokeSession(r.Context(), p.UserID, id); err != nil {
		h.writeError(w, r, err)
		return
	}
	if id == p.SessionID {
		h.clearCookies(w)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------- helpers

// principal is always present: every route is mounted behind Authenticate.
func principal(r *http.Request) auth.Principal {
	p, _ := auth.PrincipalFrom(r.Context())
	return p
}

func writeProfile(w http.ResponseWriter, p user.Profile) {
	w.Header().Set("ETag", httpx.ETag(p.RowVersion))
	httpx.WriteJSON(w, http.StatusOK, toUserResponse(p))
}

func (h *Handler) writeError(w http.ResponseWriter, r *http.Request, err error) {
	if auth.WriteThrottled(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, mfa.ErrInvalidCode):
		httpx.WriteProblem(w, r, http.StatusBadRequest, httpx.CodeMFAInvalidCode, "Invalid verification code", "")
	case errors.Is(err, mfa.ErrAlreadyEnabled):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeMFAAlreadyEnabled, "Two-factor authentication is already enabled", "")
	case errors.Is(err, mfa.ErrNotEnabled):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeMFANotEnabled, "Two-factor authentication is not enabled", "")
	case errors.Is(err, mfa.ErrRequiredForRole):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeMFARequiredForRole,
			"Two-factor authentication is required while you hold a privileged role", "")
	case errors.Is(err, auth.ErrReauthFailed):
		httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeReauthRequired, "Current password is incorrect", "")
	case errors.Is(err, auth.ErrSessionNotFound):
		httpx.WriteProblem(w, r, http.StatusNotFound, httpx.CodeSessionNotFound, "Session not found", "")
	case errors.Is(err, user.ErrLastSuperAdmin):
		httpx.WriteProblem(w, r, http.StatusConflict, httpx.CodeLastSuperAdmin,
			"The last active super administrator cannot be removed", "")
	case errors.Is(err, user.ErrNotFound), errors.Is(err, auth.ErrAccountUnavailable):
		// The account vanished after authentication (deleted concurrently).
		w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="invalid_token"`)
		httpx.WriteProblem(w, r, http.StatusUnauthorized, httpx.CodeSessionRevoked, "Session is no longer valid", "")
	case errors.Is(err, rbac.ErrInsufficientScope), errors.Is(err, rbac.ErrSubjectInactive),
		errors.Is(err, rbac.ErrResourceForbidden), errors.Is(err, rbac.ErrMFARequired):
		middleware.WriteAuthzError(w, r, err)
	default:
		httpx.WriteError(w, r, err)
	}
}
