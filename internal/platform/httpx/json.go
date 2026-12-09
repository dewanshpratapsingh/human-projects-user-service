package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
)

// decodeError is a client error found while reading a request body.
type decodeError struct {
	status              int
	code, title, detail string
}

func (e *decodeError) Error() string { return e.title + ": " + e.detail }

// DecodeJSON reads exactly one JSON object from the body into dst.
//
//   - Content-Type must be application/json (415 otherwise).
//   - The body is limited to maxBytes (413 when exceeded).
//   - Unknown fields, trailing data and type mismatches are 400s.
//
// Error details name the offending field but never echo values.
func DecodeJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	if ct := r.Header.Get("Content-Type"); ct != "" {
		mt, _, err := mime.ParseMediaType(ct)
		if err != nil || mt != "application/json" {
			return &decodeError{http.StatusUnsupportedMediaType, codeUnsupportedMediaType, "Unsupported media type", "Content-Type must be application/json"}
		}
	} else {
		return &decodeError{http.StatusUnsupportedMediaType, codeUnsupportedMediaType, "Unsupported media type", "Content-Type must be application/json"}
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return classifyDecodeError(err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return classifyDecodeError(err)
		}
		return &decodeError{http.StatusBadRequest, CodeMalformed, "Malformed request body", "body must contain a single JSON object"}
	}
	return nil
}

// DecodeOptionalJSON is DecodeJSON for endpoints whose body may be empty
// (e.g. refresh for web clients). An empty body leaves dst untouched.
func DecodeOptionalJSON(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	if r.ContentLength == 0 && r.Header.Get("Content-Type") == "" {
		return nil
	}
	return DecodeJSON(w, r, maxBytes, dst)
}

func classifyDecodeError(err error) error {
	var (
		mbe    *http.MaxBytesError
		syn    *json.SyntaxError
		typErr *json.UnmarshalTypeError
	)
	switch {
	case errors.As(err, &mbe):
		return &decodeError{http.StatusRequestEntityTooLarge, CodeBodyTooLarge, "Request body too large", fmt.Sprintf("limit is %d bytes", mbe.Limit)}
	case errors.As(err, &syn), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return &decodeError{http.StatusBadRequest, CodeMalformed, "Malformed request body", "body is not valid JSON"}
	case errors.As(err, &typErr):
		field := "/" + strings.ReplaceAll(typErr.Field, ".", "/")
		return &decodeError{http.StatusBadRequest, CodeValidation, "Request validation failed", field + " has the wrong type"}
	case strings.HasPrefix(err.Error(), "json: unknown field "):
		name := strings.Trim(strings.TrimPrefix(err.Error(), "json: unknown field "), `"`)
		return &decodeError{http.StatusBadRequest, CodeValidation, "Request validation failed", "unknown field /" + name}
	default:
		return &decodeError{http.StatusBadRequest, CodeMalformed, "Malformed request body", "body could not be decoded"}
	}
}

// WriteJSON writes v with the given status. Responses are never cached:
// every API response is user-specific.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"type":"` + problemTypeBase + `internal-error","title":"Internal server error","status":500,"code":"INTERNAL_ERROR"}`))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
