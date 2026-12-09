package user

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"backend/internal/platform/apperr"
)

// Sort orders a user list.
type Sort string

// Supported orders (API values).
const (
	SortNewestFirst Sort = "-created_at"
	SortOldestFirst Sort = "created_at"
)

// Pagination limits from the API contract.
const (
	DefaultPageSize = 20
	MaxPageSize     = 100
)

// ListParams is the admin list request, before validation.
type ListParams struct {
	Status *Status
	Role   *string
	Query  *string // case-insensitive prefix of e-mail or full name
	Sort   Sort    // empty = newest first
	Limit  int     // 0 = DefaultPageSize
	Cursor string  // opaque, from Page.NextCursor
}

// Page is one page of users with their roles.
type Page struct {
	Users      []WithRoles
	NextCursor string // empty on the last page
}

type listFilter struct {
	status, role, q *string
	cursorAt        *time.Time
	cursorID        *uuid.UUID
	oldestFirst     bool
	limit           int32
}

var roleNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{2,99}$`)

// cursor is the decoded form of the opaque page token. It records the sort
// so a token cannot be replayed against the other ordering.
type cursor struct {
	Sort      Sort      `json:"s"`
	CreatedAt time.Time `json:"t"`
	ID        uuid.UUID `json:"i"`
}

func encodeCursor(c cursor) string {
	b, _ := json.Marshal(c) // cannot fail for this struct
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (cursor, bool) {
	if len(s) > 512 {
		return cursor{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return cursor{}, false
	}
	var c cursor
	if json.Unmarshal(b, &c) != nil || c.ID == uuid.Nil || c.CreatedAt.IsZero() {
		return cursor{}, false
	}
	return c, true
}

// escapeLike escapes LIKE metacharacters so user input is matched literally.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func (p ListParams) filter() (listFilter, error) {
	var v apperr.Validator
	f := listFilter{limit: DefaultPageSize}

	switch p.Sort {
	case "", SortNewestFirst:
		p.Sort = SortNewestFirst
	case SortOldestFirst:
		f.oldestFirst = true
	default:
		v.Add("/sort", apperr.CodeInvalidValue, "sort must be -created_at or created_at")
	}

	switch {
	case p.Limit == 0:
	case p.Limit < 1 || p.Limit > MaxPageSize:
		v.Add("/limit", apperr.CodeOutOfRange, "limit must be between 1 and 100")
	default:
		f.limit = int32(p.Limit)
	}

	if p.Status != nil {
		if !p.Status.Valid() {
			v.Add("/status", apperr.CodeInvalidValue, "status must be active or disabled")
		} else {
			s := string(*p.Status)
			f.status = &s
		}
	}
	if p.Role != nil {
		if !roleNameRe.MatchString(*p.Role) {
			v.Add("/role", apperr.CodeInvalidFormat, "role is not a valid role name")
		} else {
			f.role = p.Role
		}
	}
	if p.Query != nil {
		q := strings.TrimSpace(*p.Query)
		switch n := utf8.RuneCountInString(q); {
		case n < 2:
			v.Add("/q", apperr.CodeTooShort, "q must be at least 2 characters")
		case n > 100:
			v.Add("/q", apperr.CodeTooLong, "q must be at most 100 characters")
		default:
			esc := escapeLike(q)
			f.q = &esc
		}
	}
	if p.Cursor != "" {
		c, ok := decodeCursor(p.Cursor)
		if !ok || c.Sort != p.Sort {
			v.Add("/cursor", apperr.CodeInvalidValue, "cursor is invalid or does not match the sort order")
		} else {
			f.cursorAt, f.cursorID = &c.CreatedAt, &c.ID
		}
	}
	return f, v.Err()
}
