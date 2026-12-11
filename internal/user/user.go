// Package user owns accounts: creation, profile and status changes, soft
// deletion and listing. It never sees HTTP types; authentication and
// permission checks happen in the layers above (auth, rbac, handlers).
package user

import (
	"time"

	"github.com/google/uuid"

	"backend/internal/store"
)

// Status is an account's lifecycle state.
type Status string

// Account states.
const (
	StatusActive   Status = "active"
	StatusDisabled Status = "disabled"
)

// Valid reports whether s is a known status.
func (s Status) Valid() bool { return s == StatusActive || s == StatusDisabled }

// User is the service-level view of an account. It deliberately has no
// password hash or token/authorization versions: those belong to auth.
type User struct {
	ID              uuid.UUID
	Email           string
	FullName        string
	Status          Status
	EmailVerifiedAt *time.Time
	RowVersion      int64
	CreatedAt       time.Time
	UpdatedAt       time.Time
	DeletedAt       *time.Time
}

// EmailVerified reports whether the address has been confirmed.
func (u User) EmailVerified() bool { return u.EmailVerifiedAt != nil }

// RoleRef names one role held by a user.
type RoleRef struct {
	ID   uuid.UUID
	Name string
}

// WithRoles is a user plus their roles and MFA state, for admin views.
type WithRoles struct {
	User
	Roles      []RoleRef
	MFAEnabled bool
}

// HasRole reports whether the user holds the named role.
func (u WithRoles) HasRole(name string) bool {
	for _, r := range u.Roles {
		if r.Name == name {
			return true
		}
	}
	return false
}

func fromStore(u store.User) User {
	return User{
		ID:              u.ID,
		Email:           u.Email,
		FullName:        u.FullName,
		Status:          Status(u.Status),
		EmailVerifiedAt: u.EmailVerifiedAt,
		RowVersion:      u.RowVersion,
		CreatedAt:       u.CreatedAt,
		UpdatedAt:       u.UpdatedAt,
		DeletedAt:       u.DeletedAt,
	}
}

// Role names this package needs to know.
const (
	roleDefault    = "user"
	roleSuperAdmin = "super_admin"
)

// RoleNames returns the names of roles, in order.
func RoleNames(roles []RoleRef) []string {
	out := make([]string, len(roles))
	for i, r := range roles {
		out[i] = r.Name
	}
	return out
}
