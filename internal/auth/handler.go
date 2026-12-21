package auth

import (
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"backend/internal/platform/httpx"
	"backend/internal/platform/logger"
	"backend/internal/platform/metrics"
)

// CookieSettings controls the web refresh and CSRF cookies.
type CookieSettings struct {
	Domain string // empty = host-only (recommended)
	Secure bool   // false only for local HTTP development
}

// Handler serves /v1/auth/*.
type Handler struct {
	svc      *Service
	csrf     *CSRF
	cookies  CookieSettings
	origins  map[string]bool
	maxBytes int64
	metrics  *metrics.Metrics
}

// WithMetrics records authentication outcomes and returns h.
func (h *Handler) WithMetrics(m *metrics.Metrics) *Handler {
	h.metrics = m
	return h
}

// NewHandler returns the auth HTTP handler. allowedOrigins are the browser
// origins allowed to use the cookie flow (same list as CORS).
func NewHandler(svc *Service, csrf *CSRF, cookies CookieSettings, allowedOrigins []string, maxBodyBytes int64) *Handler {
	o := make(map[string]bool, len(allowedOrigins))
	for _, origin := range allowedOrigins {
		o[strings.ToLower(strings.TrimRight(origin, "/"))] = true
	}
	return &Handler{svc: svc, csrf: csrf, cookies: cookies, origins: o, maxBytes: maxBodyBytes}
}

// RouteMounter registers an operation behind its authorization policy
// (implemented by middleware.Guard).
type RouteMounter interface {
	Mount(r chi.Router, operationID string, h http.HandlerFunc, extra ...func(http.Handler) http.Handler)
}

// Routes registers the endpoints. limit is the stricter per-IP limit for
// the unauthenticated credential endpoints. idem returns the Idempotency-Key
// middleware for an operation (signup, forgot-password, resend-verification).
func (h *Handler) Routes(r chi.Router, m RouteMounter, limit func(http.Handler) http.Handler, idem func(op string) func(http.Handler) http.Handler) {
	m.Mount(r, "signup", h.signup, limit, idem("signup"))
	m.Mount(r, "signin", h.signin, limit)
	m.Mount(r, "refreshTokens", h.refresh, limit)
	m.Mount(r, "verifyMfa", h.verifyMFA, limit)
	m.Mount(r, "forgotPassword", h.forgotPassword, limit, idem("forgotPassword"))
	m.Mount(r, "resetPassword", h.resetPassword, limit)
	m.Mount(r, "verifyEmail", h.verifyEmail, limit)
	m.Mount(r, "resendVerification", h.resendVerification, limit, idem("resendVerification"))
	m.Mount(r, "logout", h.logout)
	m.Mount(r, "logoutAll", h.logoutAll)
}

// ---------------------------------------------------------------- DTOs

type signupRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	FullName string `json:"full_name"`
}

type signinRequest struct {
	Email      string `json:"email"`
	Password   string `json:"password"`
	ClientType string `json:"client_type"`
	DeviceName string `json:"device_name"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type authTokensResponse struct {
	Status           string `json:"status"`
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshToken     string `json:"refresh_token,omitempty"`
	RefreshExpiresIn int64  `json:"refresh_expires_in,omitempty"`
	SessionID        string `json:"session_id"`
}

type mfaChallengeResponse struct {
	Status    string   `json:"status"`
	MFAToken  string   `json:"mfa_token"`
	ExpiresIn int64    `json:"expires_in"`
	Methods   []string `json:"methods"`
}

type acceptedResponse struct {
	Status string `json:"status"`
}

// ---------------------------------------------------------------- handlers

func (h *Handler) signup(w http.ResponseWriter, r *http.Request) {
	var req signupRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	err := h.svc.Signup(r.Context(), SignupInput(req))
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, acceptedResponse{Status: "accepted"})
}

func (h *Handler) signin(w http.ResponseWriter, r *http.Request) {
	var req signinRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	client := ClientInfo{
		Type: ClientType(req.ClientType), DeviceName: req.DeviceName,
		UserAgent: r.UserAgent(), IP: httpx.ClientIP(r),
	}
	res, err := h.svc.Signin(r.Context(), SigninInput{Email: req.Email, Password: req.Password, Client: client})
	h.signinOutcome(r, res, err)
	if WriteThrottled(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, ErrInvalidCredentials):
		httpx.WriteProblem(w, r, http.StatusUnauthorized, httpx.CodeInvalidCredentials, "Invalid e-mail or password", "")
		return
	case err != nil:
		httpx.WriteError(w, r, err)
		return
	}

	if res.Challenge != nil {
		httpx.WriteJSON(w, http.StatusOK, mfaChallengeResponse{
			Status: "mfa_required", MFAToken: res.Challenge.Token,
			ExpiresIn: secondsUntil(res.Challenge.ExpiresAt), Methods: []string{"totp", "recovery_code"},
		})
		return
	}
	h.writeTokens(w, r, client.Type, *res.Tokens)
}

func (h *Handler) refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := httpx.DecodeOptionalJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	client := ClientInfo{UserAgent: r.UserAgent(), IP: httpx.ClientIP(r)}

	token := req.RefreshToken
	if token != "" {
		client.Type = ClientMobile
	} else {
		client.Type = ClientWeb
		c, err := r.Cookie(h.refreshCookieName())
		if err != nil || c.Value == "" {
			unauthorizedProblem(w, r, httpx.CodeTokenMissing, "Refresh token required")
			return
		}
		token = c.Value
		if !h.checkBrowserRequest(r, token) {
			httpx.WriteProblem(w, r, http.StatusForbidden, httpx.CodeCSRFInvalid, "CSRF check failed", "")
			return
		}
	}

	pair, err := h.svc.Sessions().Refresh(r.Context(), token, client)
	h.metrics.Refresh(refreshResult(err))
	if err != nil {
		if client.Type == ClientWeb {
			h.clearCookies(w)
		}
		switch {
		case errors.Is(err, ErrTokenExpired):
			unauthorizedProblem(w, r, httpx.CodeTokenExpired, "Refresh token expired")
		case errors.Is(err, ErrRefreshReused):
			unauthorizedProblem(w, r, httpx.CodeRefreshReused, "Refresh token reuse detected; session revoked")
		case errors.Is(err, ErrSessionRevoked), errors.Is(err, ErrAccountUnavailable):
			unauthorizedProblem(w, r, httpx.CodeSessionRevoked, "Session is no longer valid")
		case errors.Is(err, ErrRefreshInvalid):
			unauthorizedProblem(w, r, httpx.CodeTokenInvalid, "Refresh token invalid")
		default:
			httpx.WriteError(w, r, err)
		}
		return
	}
	h.writeTokens(w, r, client.Type, pair)
}

func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	if err := h.svc.Sessions().Logout(r.Context(), p.UserID, p.SessionID); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	h.clearCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) logoutAll(w http.ResponseWriter, r *http.Request) {
	p, _ := PrincipalFrom(r.Context())
	err := h.svc.Sessions().LogoutAll(r.Context(), p.UserID)
	if errors.Is(err, ErrAccountUnavailable) {
		unauthorizedProblem(w, r, httpx.CodeSessionRevoked, "Session is no longer valid")
		return
	}
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	h.clearCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

// ---------------------------------------------------------------- helpers

// writeTokens sends a token pair. Web clients receive the refresh token
// only as an HttpOnly cookie (never in the body) plus a CSRF cookie; mobile
// clients receive it in the body.
func (h *Handler) writeTokens(w http.ResponseWriter, r *http.Request, ct ClientType, p TokenPair) {
	resp := authTokensResponse{
		Status: "authenticated", AccessToken: p.AccessToken, TokenType: "Bearer",
		ExpiresIn: secondsUntil(p.AccessExpiresAt), SessionID: p.SessionID.String(),
	}
	if ct == ClientMobile {
		resp.RefreshToken = p.RefreshToken
		resp.RefreshExpiresIn = secondsUntil(p.RefreshExpiresAt)
	} else {
		csrf, err := h.csrf.Issue(p.SessionID)
		if err != nil {
			httpx.WriteError(w, r, err)
			return
		}
		h.setCookies(w, p, csrf)
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

// checkBrowserRequest guards the cookie flow: the Origin must be an
// allowed browser origin and the CSRF header must match the CSRF cookie and
// be bound to the refresh token's session.
func (h *Handler) checkBrowserRequest(r *http.Request, refreshToken string) bool {
	origin := strings.ToLower(strings.TrimRight(r.Header.Get("Origin"), "/"))
	if origin == "" || !h.origins[origin] {
		return false
	}
	claims, err := h.svc.tokens.VerifyRefresh(refreshToken)
	if err != nil {
		// Let Refresh report the precise token error; CSRF still has to
		// hold, but without a session id it cannot be checked, so refuse.
		return false
	}
	cookie, err := r.Cookie(h.csrfCookieName())
	if err != nil {
		return false
	}
	return h.csrf.Verify(claims.SessionID, r.Header.Get("X-CSRF-Token"), cookie.Value)
}

func (h *Handler) refreshCookieName() string {
	if h.cookies.Secure {
		return "__Secure-refresh_token"
	}
	return "refresh_token"
}

func (h *Handler) csrfCookieName() string {
	if h.cookies.Secure && h.cookies.Domain == "" {
		return "__Host-csrf_token"
	}
	return "csrf_token"
}

func (h *Handler) setCookies(w http.ResponseWriter, p TokenPair, csrf string) {
	maxAge := int(time.Until(p.RefreshExpiresAt).Seconds())
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // HttpOnly, SameSite=Lax; Secure comes from config and is required outside development
		Name: h.refreshCookieName(), Value: p.RefreshToken, Path: "/v1/auth", Domain: h.cookies.Domain,
		MaxAge: maxAge, HttpOnly: true, Secure: h.cookies.Secure, SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // readable by design (double-submit CSRF); Secure from config, required outside development
		Name: h.csrfCookieName(), Value: csrf, Path: "/", Domain: h.cookies.Domain,
		MaxAge: maxAge, HttpOnly: false, Secure: h.cookies.Secure, SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handler) clearCookies(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // expires the refresh cookie (HttpOnly); Secure from config
		Name: h.refreshCookieName(), Value: "", Path: "/v1/auth", Domain: h.cookies.Domain,
		MaxAge: -1, HttpOnly: true, Secure: h.cookies.Secure, SameSite: http.SameSiteLaxMode,
	})
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // expires the readable CSRF cookie; Secure from config
		Name: h.csrfCookieName(), Value: "", Path: "/", Domain: h.cookies.Domain,
		MaxAge: -1, Secure: h.cookies.Secure, SameSite: http.SameSiteLaxMode,
	})
}

func unauthorizedProblem(w http.ResponseWriter, r *http.Request, code, title string) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="invalid_token"`)
	httpx.WriteProblem(w, r, http.StatusUnauthorized, code, title, "")
}

func secondsUntil(t time.Time) int64 {
	s := int64(time.Until(t).Round(time.Second).Seconds())
	if s < 0 {
		return 0
	}
	return s
}

// WriteThrottled writes the response for a *ThrottledError (429 with
// Retry-After, or 503 when the limiter could not decide) and reports
// whether err was one.
func WriteThrottled(w http.ResponseWriter, r *http.Request, err error) bool {
	var throttled *ThrottledError
	if !errors.As(err, &throttled) {
		return false
	}
	if throttled.Unavailable {
		w.Header().Set("Retry-After", "30")
		httpx.WriteProblem(w, r, http.StatusServiceUnavailable, httpx.CodeServiceUnavailable, "Service temporarily unavailable", "")
		return true
	}
	w.Header().Set("Retry-After", strconv.Itoa(max(int(math.Ceil(throttled.RetryAfter.Seconds())), 1)))
	httpx.WriteProblem(w, r, http.StatusTooManyRequests, httpx.CodeRateLimited, "Too many requests", "")
	return true
}

// ClearCookies expires the web refresh and CSRF cookies. Used whenever the
// caller's session ends outside /v1/auth (password change, account
// deletion, revoking the current session).
func (h *Handler) ClearCookies(w http.ResponseWriter) { h.clearCookies(w) }

// signinOutcome counts the result and logs failures for security
// monitoring (no e-mail address: the access log has the client IP).
func (h *Handler) signinOutcome(r *http.Request, res SigninResult, err error) {
	var throttled *ThrottledError
	result := "success"
	switch {
	case errors.As(err, &throttled):
		result = "throttled"
	case errors.Is(err, ErrInvalidCredentials):
		result = "invalid_credentials"
	case err != nil:
		result = "error"
	case res.Challenge != nil:
		result = "mfa_required"
	}
	h.metrics.Signin(result)
	if result == "invalid_credentials" || result == "throttled" {
		logger.FromContext(r.Context()).Info("sign-in refused", slog.String("result", result),
			slog.String("client_ip", httpx.ClientIP(r).String()))
	}
}

func refreshResult(err error) string {
	switch {
	case err == nil:
		return "success"
	case errors.Is(err, ErrRefreshReused):
		return "reused"
	case errors.Is(err, ErrTokenExpired):
		return "expired"
	case errors.Is(err, ErrSessionRevoked), errors.Is(err, ErrAccountUnavailable):
		return "revoked"
	case errors.Is(err, ErrRefreshInvalid):
		return "invalid"
	}
	return "error"
}

func mfaResult(err error) string {
	var throttled *ThrottledError
	switch {
	case err == nil:
		return "success"
	case errors.As(err, &throttled):
		return "throttled"
	case errors.Is(err, ErrMFAInvalidCode):
		return "invalid_code"
	case errors.Is(err, ErrTokenInvalid), errors.Is(err, ErrTokenExpired):
		return "invalid_challenge"
	}
	return "error"
}
