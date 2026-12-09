package auth

import (
	"errors"
	"time"
)

// Session and refresh errors. The HTTP layer maps them to problem codes:
//
//	ErrRefreshInvalid    -> 401 AUTH_TOKEN_INVALID
//	ErrTokenExpired      -> 401 AUTH_TOKEN_EXPIRED
//	ErrRefreshReused     -> 401 AUTH_REFRESH_REUSED (session has been revoked)
//	ErrSessionRevoked    -> 401 AUTH_SESSION_REVOKED
//	ErrAccountUnavailable-> 401 AUTH_INVALID_CREDENTIALS (never reveal why)
//	ErrSessionNotFound   -> 404 SESSION_NOT_FOUND
var (
	ErrRefreshInvalid     = errors.New("auth: refresh token invalid")
	ErrRefreshReused      = errors.New("auth: refresh token reused; session revoked")
	ErrSessionRevoked     = errors.New("auth: session revoked or expired")
	ErrAccountUnavailable = errors.New("auth: account disabled or deleted")
	ErrSessionNotFound    = errors.New("auth: session not found")
)

// ThrottledError is returned when a SigninThrottle rejects an attempt.
// The HTTP layer maps it to 429 RATE_LIMITED with Retry-After, or to 503
// when the limiter could not decide and auth fails closed.
type ThrottledError struct {
	RetryAfter  time.Duration
	Unavailable bool
}

func (e *ThrottledError) Error() string { return "auth: sign-in throttled" }
