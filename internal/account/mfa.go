package account

import (
	"net/http"

	"backend/internal/platform/apperr"
	"backend/internal/platform/httpx"
)

type totpEnrollment struct {
	FactorID   string `json:"factor_id"`
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
}

type recoveryCodes struct {
	RecoveryCodes []string `json:"recovery_codes"`
}

type codeRequest struct {
	Code string `json:"code"`
}

type disableRequest struct {
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

func (h *Handler) beginTOTP(w http.ResponseWriter, r *http.Request) {
	e, err := h.mfa.Begin(r.Context(), principal(r).UserID)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, totpEnrollment{FactorID: e.FactorID.String(), Secret: e.Secret, OTPAuthURI: e.URI})
}

func (h *Handler) activateTOTP(w http.ResponseWriter, r *http.Request) {
	code, ok := h.decodeCode(w, r)
	if !ok {
		return
	}
	p := principal(r)
	codes, err := h.mfa.Activate(r.Context(), p.UserID, p.SessionID, code)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, recoveryCodes{RecoveryCodes: codes})
}

func (h *Handler) rotateCodes(w http.ResponseWriter, r *http.Request) {
	code, ok := h.decodeCode(w, r)
	if !ok {
		return
	}
	codes, err := h.mfa.RotateRecoveryCodes(r.Context(), principal(r).UserID, code)
	if err != nil {
		h.writeError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, recoveryCodes{RecoveryCodes: codes})
}

// disableTOTP needs both the password and a current code: possession of
// an access token alone is never enough to remove the second factor.
func (h *Handler) disableTOTP(w http.ResponseWriter, r *http.Request) {
	var req disableRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if req.Code == "" {
		httpx.WriteError(w, r, apperr.Invalid("/code", apperr.CodeRequired, "code is required"))
		return
	}
	uid := principal(r).UserID
	if err := h.auth.CheckPassword(r.Context(), uid, req.CurrentPassword); err != nil {
		h.writeError(w, r, err)
		return
	}
	if err := h.mfa.Disable(r.Context(), uid, req.Code); err != nil {
		h.writeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) decodeCode(w http.ResponseWriter, r *http.Request) (string, bool) {
	var req codeRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return "", false
	}
	if req.Code == "" {
		httpx.WriteError(w, r, apperr.Invalid("/code", apperr.CodeRequired, "code is required"))
		return "", false
	}
	return req.Code, true
}
