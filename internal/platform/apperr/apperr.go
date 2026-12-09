// Package apperr holds error types shared by every module. Domain packages
// define their own sentinel errors; the HTTP layer maps both to RFC 9457
// problem responses.
package apperr

import (
	"errors"
	"strings"
)

// FieldError describes one invalid input field. Field is a JSON pointer
// ("/email"); Code is a stable machine-readable reason.
type FieldError struct {
	Field   string
	Code    string
	Message string
}

// Common field error codes.
const (
	CodeRequired      = "required"
	CodeInvalidFormat = "invalid_format"
	CodeTooShort      = "too_short"
	CodeTooLong       = "too_long"
	CodeOutOfRange    = "out_of_range"
	CodeInvalidValue  = "invalid_value"
)

// ValidationError reports one or more invalid fields. Messages never echo
// the submitted value.
type ValidationError struct {
	Fields []FieldError
}

func (e *ValidationError) Error() string {
	parts := make([]string, 0, len(e.Fields))
	for _, f := range e.Fields {
		parts = append(parts, f.Field+": "+f.Code)
	}
	return "validation failed: " + strings.Join(parts, ", ")
}

// Validator collects field errors.
type Validator struct {
	fields []FieldError
}

// Add records a field error.
func (v *Validator) Add(field, code, message string) {
	v.fields = append(v.fields, FieldError{Field: field, Code: code, Message: message})
}

// Merge adds the fields of err if it is a ValidationError, and reports
// whether it was one.
func (v *Validator) Merge(err error) bool {
	var ve *ValidationError
	if errors.As(err, &ve) {
		v.fields = append(v.fields, ve.Fields...)
		return true
	}
	return false
}

// Err returns a *ValidationError, or nil when nothing was added.
func (v *Validator) Err() error {
	if len(v.fields) == 0 {
		return nil
	}
	return &ValidationError{Fields: v.fields}
}

// Invalid is shorthand for a single-field ValidationError.
func Invalid(field, code, message string) error {
	return &ValidationError{Fields: []FieldError{{Field: field, Code: code, Message: message}}}
}

// IsValidation reports whether err is (or wraps) a ValidationError.
func IsValidation(err error) bool {
	var ve *ValidationError
	return errors.As(err, &ve)
}
