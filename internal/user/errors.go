package user

import "errors"

// Domain errors. The HTTP layer maps them to problem codes:
//
//	ErrNotFound        -> 404 USER_NOT_FOUND
//	ErrEmailTaken      -> 409 USER_EMAIL_ALREADY_EXISTS
//	ErrVersionConflict -> 412 USER_VERSION_CONFLICT
//	ErrLastSuperAdmin  -> 409 RBAC_LAST_SUPER_ADMIN
//	ErrNotDeleted      -> 409 (restore of a live account)
//	apperr.ValidationError -> 400 REQUEST_VALIDATION_FAILED
var (
	ErrNotFound        = errors.New("user: not found")
	ErrEmailTaken      = errors.New("user: e-mail already in use")
	ErrVersionConflict = errors.New("user: version conflict")
	ErrLastSuperAdmin  = errors.New("user: would remove the last active super administrator")
	ErrNotDeleted      = errors.New("user: account is not deleted")
)
