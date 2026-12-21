package rbac_test

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/platform/testenv"
	"backend/internal/rbac"
	"backend/internal/store"
)

func TestRegistryShape(t *testing.T) {
	name := regexp.MustCompile(`^[a-z]+:[a-z_]+(:self)?$`)
	seen := map[rbac.Scope]bool{}
	for _, s := range rbac.Registry() {
		if !name.MatchString(string(s.Name)) {
			t.Errorf("%q: not module:action[:self]", s.Name)
		}
		if seen[s.Name] {
			t.Errorf("%q registered twice", s.Name)
		}
		seen[s.Name] = true
		module, action, _ := strings.Cut(string(s.Name), ":")
		if s.Module != module || s.Action != action {
			t.Errorf("%q: module/action %q/%q do not match the name", s.Name, s.Module, s.Action)
		}
		if s.Description == "" {
			t.Errorf("%q: no description", s.Name)
		}
		if strings.HasSuffix(string(s.Name), ":self") && s.Privileged {
			t.Errorf("%q: self scopes cannot be privileged", s.Name)
		}
		if got, ok := rbac.Lookup(string(s.Name)); !ok || got != s {
			t.Errorf("Lookup(%q) = %v %v", s.Name, got, ok)
		}
	}
	for _, bad := range []string{"", "*", "users:*", "users", "USERS:READ", "users:read "} {
		if _, ok := rbac.Lookup(bad); ok {
			t.Errorf("Lookup(%q) succeeded", bad)
		}
	}
}

// The registry in code and the seeded scopes table are the same set.
func TestRegistryMatchesDatabase(t *testing.T) {
	testenv.LockSchema(t, false)
	pool, err := pgxpool.New(context.Background(), testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	rows, err := store.New(pool).ListScopes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var db, code []string
	for _, r := range rows {
		db = append(db, strings.Join([]string{r.Name, r.Module, r.Action, boolStr(r.IsPrivileged)}, "|"))
	}
	for _, s := range rbac.Registry() {
		code = append(code, strings.Join([]string{string(s.Name), s.Module, s.Action, boolStr(s.Privileged)}, "|"))
	}
	slices.Sort(db)
	slices.Sort(code)
	if !slices.Equal(db, code) {
		t.Fatalf("registry and database differ\ncode: %v\n  db: %v", code, db)
	}
}

func boolStr(b bool) string {
	if b {
		return "privileged"
	}
	return "-"
}

// ":self" scopes never grant access to another user's resource.
func TestCanAccessOwnership(t *testing.T) {
	me, other := uuid.New(), uuid.New()
	set := func(s ...rbac.Scope) rbac.ScopeSet {
		out := rbac.ScopeSet{}
		for _, x := range s {
			out[string(x)] = struct{}{}
		}
		return out
	}
	cases := []struct {
		name  string
		set   rbac.ScopeSet
		owner uuid.UUID
		ok    bool
	}{
		{"self scope, own resource", set(rbac.UsersReadSelf), me, true},
		{"self scope, other's resource", set(rbac.UsersReadSelf), other, false},
		{"any scope, other's resource", set(rbac.UsersRead), other, true},
		{"any scope, own resource", set(rbac.UsersRead), me, true},
		{"no scope, own resource", set(), me, false},
		{"unrelated scope", set(rbac.UsersWriteSelf, rbac.AuditRead), me, false},
		{"nil owner is never owned", set(rbac.UsersReadSelf), uuid.Nil, false},
	}
	for _, tc := range cases {
		err := rbac.CanAccess(tc.set, me, tc.owner, rbac.UsersRead, rbac.UsersReadSelf)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.name, err)
		}
		if err != nil && !errors.Is(err, rbac.ErrResourceForbidden) {
			t.Errorf("%s: want ErrResourceForbidden, got %v", tc.name, err)
		}
	}
}
