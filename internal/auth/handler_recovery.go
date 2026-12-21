package auth

import (
	"errors"
	"net/http"

	"backend/internal/platform/httpx"
)

type mfaVerifyRequest struct {
	MFAToken     string `json:"mfa_token"`
	Code         string `json:"code"`
	RecoveryCode string `json:"recovery_code"`
	ClientType   string `json:"client_type"`
	DeviceName   string `json:"device_name"`
}

type emailRequest struct {
	Email string `json:"email"`
}

type tokenRequest struct {
	Token string `json:"token"`
}

type resetPasswordRequest struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
}

func (h *Handler) verifyMFA(w http.ResponseWriter, r *http.Request) {
	var req mfaVerifyRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	client := ClientInfo{
		Type: ClientType(req.ClientType), DeviceName: req.DeviceName,
		UserAgent: r.UserAgent(), IP: httpx.ClientIP(r),
	}
	pair, err := h.svc.CompleteMFA(r.Context(), CompleteMFAInput{
		ChallengeToken: req.MFAToken, Code: req.Code, RecoveryCode: req.RecoveryCode, Client: client,
	})
	h.metrics.MFA(mfaResult(err))
	if WriteThrottled(w, r, err) {
		return
	}
	switch {
	case errors.Is(err, ErrTokenExpired):
		unauthorizedProblem(w, r, httpx.CodeTokenExpired, "MFA challenge expired; sign in again")
		return
	case errors.Is(err, ErrTokenInvalid):
		unauthorizedProblem(w, r, httpx.CodeTokenInvalid, "MFA challenge invalid")
		return
	case errors.Is(err, ErrMFAInvalidCode):
		httpx.WriteProblem(w, r, http.StatusUnauthorized, httpx.CodeMFAInvalidCode, "Invalid verification code", "")
		return
	case err != nil:
		httpx.WriteError(w, r, err)
		return
	}
	h.writeTokens(w, r, client.Type, pair)
}

func (h *Handler) forgotPassword(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.svc.ForgotPassword(r.Context(), req.Email); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, acceptedResponse{Status: "accepted"})
}

func (h *Handler) resendVerification(w http.ResponseWriter, r *http.Request) {
	var req emailRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.svc.ResendVerification(r.Context(), req.Email); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, acceptedResponse{Status: "accepted"})
}

func (h *Handler) verifyEmail(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.svc.VerifyEmail(r.Context(), req.Token); err != nil {
		writeOneTimeError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) resetPassword(w http.ResponseWriter, r *http.Request) {
	var req resetPasswordRequest
	if err := httpx.DecodeJSON(w, r, h.maxBytes, &req); err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if err := h.svc.ResetPassword(r.Context(), req.Token, req.NewPassword); err != nil {
		writeOneTimeError(w, r, err)
		return
	}
	h.clearCookies(w)
	w.WriteHeader(http.StatusNoContent)
}

func writeOneTimeError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, ErrOneTimeTokenInvalid) {
		httpx.WriteProblem(w, r, http.StatusBadRequest, httpx.CodeOneTimeTokenInvalid, "The link is invalid or has expired", "")
		return
	}
	httpx.WriteError(w, r, err)
}
