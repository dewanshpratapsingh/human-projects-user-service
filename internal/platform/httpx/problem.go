// Package httpx holds HTTP plumbing shared by every handler: RFC 9457
// problem responses, strict JSON decoding and JSON writing.
package httpx

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"backend/internal/platform/apperr"
	"backend/internal/platform/database"
	"backend/internal/platform/logger"
)

// Stable error codes (mirrors components.schemas.ErrorCode in the OpenAPI
// contract). Only add codes there first.
//
//nolint:gosec // G101: error codes such as AUTH_TOKEN_INVALID are not credentials.
const (
	CodeMalformed            = "REQUEST_MALFORMED"
	CodeValidation           = "REQUEST_VALIDATION_FAILED"
	CodeBodyTooLarge         = "REQUEST_BODY_TOO_LARGE"
	CodeRateLimited          = "RATE_LIMITED"
	CodeInvalidCredentials   = "AUTH_INVALID_CREDENTIALS"
	CodeTokenMissing         = "AUTH_TOKEN_MISSING"
	CodeTokenInvalid         = "AUTH_TOKEN_INVALID"
	CodeTokenExpired         = "AUTH_TOKEN_EXPIRED"
	CodeSessionRevoked       = "AUTH_SESSION_REVOKED"
	CodeRefreshReused        = "AUTH_REFRESH_REUSED"
	CodeCSRFInvalid          = "AUTH_CSRF_INVALID"
	CodeInsufficientScope    = "RBAC_INSUFFICIENT_SCOPE"
	CodeResourceForbidden    = "RBAC_RESOURCE_FORBIDDEN"
	CodeMFARequired          = "AUTH_MFA_REQUIRED"
	CodeReauthRequired       = "AUTH_REAUTH_REQUIRED"
	CodeSessionNotFound      = "SESSION_NOT_FOUND"
	CodeLastSuperAdmin       = "RBAC_LAST_SUPER_ADMIN"
	CodeUserNotFound         = "USER_NOT_FOUND"
	CodeUserVersionConflict  = "USER_VERSION_CONFLICT"
	CodeUnknownScope         = "RBAC_UNKNOWN_SCOPE"
	CodeRoleNotFound         = "ROLE_NOT_FOUND"
	CodeRoleNameTaken        = "ROLE_NAME_TAKEN"
	CodeRoleInUse            = "ROLE_IN_USE"
	CodeRoleVersionConflict  = "ROLE_VERSION_CONFLICT"
	CodeSystemRoleProtected  = "RBAC_SYSTEM_ROLE_PROTECTED"
	CodeRoleNotDelegable     = "RBAC_ROLE_NOT_DELEGABLE"
	CodeSelfEscalation       = "RBAC_SELF_ESCALATION"
	CodeMFARequiredForRole   = "RBAC_MFA_REQUIRED_FOR_ROLE"
	CodeMFAInvalidCode       = "AUTH_MFA_INVALID_CODE"
	CodeOneTimeTokenInvalid  = "AUTH_ONE_TIME_TOKEN_INVALID"
	CodeMFAAlreadyEnabled    = "MFA_ALREADY_ENABLED"
	CodeMFANotEnabled        = "MFA_NOT_ENABLED"
	CodeInternal             = "INTERNAL_ERROR"
	CodeServiceUnavailable   = "SERVICE_UNAVAILABLE"
	codeNotFound             = "NOT_FOUND"
	codeMethodNotAllowed     = "METHOD_NOT_ALLOWED"
	codeUnsupportedMediaType = "UNSUPPORTED_MEDIA_TYPE"
)

// Problem is an RFC 9457 problem details body.
type Problem struct {
	Type      string       `json:"type"`
	Title     string       `json:"title"`
	Status    int          `json:"status"`
	Detail    string       `json:"detail,omitempty"`
	Instance  string       `json:"instance,omitempty"`
	Code      string       `json:"code"`
	RequestID string       `json:"request_id,omitempty"`
	Errors    []FieldError `json:"errors,omitempty"`
}

// FieldError is one entry of Problem.Errors.
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message,omitempty"`
}

// problemTypeBase prefixes every problem type URI. Types are stable
// identifiers, not necessarily resolvable URLs.
const problemTypeBase = "https://errors.backend.example/"

// WriteProblem writes a problem response. title is short and stable;
// detail is optional and must never contain secrets or internal errors.
func WriteProblem(w http.ResponseWriter, r *http.Request, status int, code, title, detail string) {
	writeProblem(w, r, Problem{Status: status, Code: code, Title: title, Detail: detail})
}

func writeProblem(w http.ResponseWriter, r *http.Request, p Problem) {
	p.Type = problemTypeBase + kebab(p.Code)
	p.Instance = r.URL.Path
	p.RequestID = RequestID(r.Context())
	if p.Title == "" {
		p.Title = http.StatusText(p.Status)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(p.Status)
	_ = json.NewEncoder(w).Encode(p)
}

// WriteValidation turns an apperr.ValidationError into a 400 problem.
func WriteValidation(w http.ResponseWriter, r *http.Request, ve *apperr.ValidationError) {
	p := Problem{Status: http.StatusBadRequest, Code: CodeValidation, Title: "Request validation failed"}
	for _, f := range ve.Fields {
		p.Errors = append(p.Errors, FieldError{Field: f.Field, Code: f.Code, Message: f.Message})
	}
	writeProblem(w, r, p)
}

// WriteInternal logs err with the request id and returns a generic 500.
// Internal details never reach the client.
func WriteInternal(w http.ResponseWriter, r *http.Request, err error) {
	logger.FromContext(r.Context()).Error("request failed",
		slog.String("method", r.Method), slog.String("path", r.URL.Path), slog.String("error", err.Error()))
	WriteProblem(w, r, http.StatusInternalServerError, CodeInternal, "Internal server error", "")
}

// WriteError handles the errors every handler can meet (validation, body
// decoding) and falls back to 500. Domain errors are mapped by the handler
// before calling this.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	var ve *apperr.ValidationError
	var de *decodeError
	switch {
	case errors.As(err, &ve):
		WriteValidation(w, r, ve)
	case errors.As(err, &de):
		WriteProblem(w, r, de.status, de.code, de.title, de.detail)
	case database.IsUnavailable(err):
		logger.FromContext(r.Context()).Error("database unavailable", slog.String("error", err.Error()))
		w.Header().Set("Retry-After", "5")
		WriteProblem(w, r, http.StatusServiceUnavailable, CodeServiceUnavailable, "Service unavailable", "")
	default:
		WriteInternal(w, r, err)
	}
}

// NotFound and MethodNotAllowed are router fallbacks.
func NotFound(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, http.StatusNotFound, codeNotFound, "Not found", "")
}

func MethodNotAllowed(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, http.StatusMethodNotAllowed, codeMethodNotAllowed, "Method not allowed", "")
}

func kebab(code string) string {
	b := []byte(code)
	for i, c := range b {
		switch {
		case c == '_':
			b[i] = '-'
		case c >= 'A' && c <= 'Z':
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
