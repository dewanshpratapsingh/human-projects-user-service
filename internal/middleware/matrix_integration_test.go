package middleware_test

// Stage 12 exit: the permission matrix. Every authenticated operation in
// the policy table is mounted at its real method and path behind the real
// guard, and called as a user with no roles, user, admin and super_admin,
// with and without MFA. The expected outcomes below are written out by
// hand from docs/ARCHITECTURE.md, independently of internal/rbac/policy.go.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"backend/internal/rbac"
	"backend/internal/store"
)

var roleSuperAdmin = uuid.MustParse("01900000-0000-7000-8000-000000000001")

// Who may call each operation: n = no roles, u = user, a = admin,
// s = super_admin. A trailing "+mfa" means the caller must also have MFA.
var expectedMatrix = map[string]string{
	"logout":    "nuas",
	"logoutAll": "nuas",

	"getMe":               "uas",
	"updateMe":            "uas",
	"deleteMe":            "uas",
	"changeMyPassword":    "uas",
	"listMySessions":      "uas",
	"revokeMySession":     "uas",
	"beginTotpEnrollment": "uas",
	"disableTotp":         "uas",
	"activateTotp":        "uas",
	"rotateRecoveryCodes": "uas",

	"listUsers":        "as",
	"getUser":          "as",
	"updateUser":       "as",
	"deleteUser":       "as",
	"replaceUserRoles": "as+mfa",
	"listAuditLogs":    "as",

	"listRoles":  "as",
	"getRole":    "as",
	"listScopes": "as",

	"createRole":        "s",
	"updateRole":        "s",
	"deleteRole":        "s",
	"replaceRoleScopes": "s+mfa",
}

var pathParam = regexp.MustCompile(`\{[^}]+\}`)

func TestPermissionMatrix(t *testing.T) {
	e := newRevEnv(t, true)

	r := chi.NewRouter()
	mounted := map[string]bool{}
	for _, p := range rbac.Policies() {
		if p.Access == rbac.Public {
			continue
		}
		mounted[p.Operation] = true
		r.With(e.guard.Op(p.Operation)).Method(p.Method, p.Path,
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	}
	for op := range expectedMatrix {
		if !mounted[op] {
			t.Errorf("matrix lists %q but no authenticated policy exists", op)
		}
	}
	for op := range mounted {
		if _, ok := expectedMatrix[op]; !ok {
			t.Errorf("operation %q is missing from the expected matrix", op)
		}
	}

	type caller struct {
		code  byte
		mfa   bool
		token string
	}
	var callers []caller
	for _, c := range []struct {
		code  byte
		roles []uuid.UUID
	}{{'n', nil}, {'u', []uuid.UUID{roleUser}}, {'a', []uuid.UUID{roleUser, roleAdmin}}, {'s', []uuid.UUID{roleUser, roleSuperAdmin}}} {
		for _, mfa := range []bool{false, true} {
			id, pair := e.newUser(c.roles...)
			if mfa {
				e.enrollMFA(id)
			}
			callers = append(callers, caller{c.code, mfa, pair.AccessToken})
		}
	}

	for _, p := range rbac.Policies() {
		want, ok := expectedMatrix[p.Operation]
		if !ok {
			continue
		}
		allowed, needMFA, _ := strings.Cut(want, "+")
		path := pathParam.ReplaceAllStringFunc(p.Path, func(string) string { return uuid.NewString() })
		for _, c := range callers {
			req := httptest.NewRequest(p.Method, path, nil)
			req.Header.Set("Authorization", "Bearer "+c.token)
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)

			hasRole := strings.IndexByte(allowed, c.code) >= 0
			wantStatus, wantCode := http.StatusNoContent, ""
			switch {
			case !hasRole:
				wantStatus, wantCode = http.StatusForbidden, "RBAC_INSUFFICIENT_SCOPE"
			case needMFA == "mfa" && !c.mfa:
				wantStatus, wantCode = http.StatusForbidden, "AUTH_MFA_REQUIRED"
			}
			if rec.Code != wantStatus || !strings.Contains(rec.Body.String(), wantCode) {
				t.Errorf("%s %s as %c (mfa=%v): got %d %s, want %d %s",
					p.Method, p.Path, c.code, c.mfa, rec.Code, rec.Body.String(), wantStatus, wantCode)
			}
		}
	}

	// Unauthenticated calls to every protected operation are 401.
	for _, p := range rbac.Policies() {
		if p.Access == rbac.Public {
			continue
		}
		req := httptest.NewRequest(p.Method, pathParam.ReplaceAllString(p.Path, uuid.NewString()), nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a token: %d", p.Method, p.Path, rec.Code)
		}
	}
}

func TestGuardRejectsUnknownOperation(t *testing.T) {
	e := newRevEnv(t, false)
	defer func() {
		if recover() == nil {
			t.Fatal("unknown operation id did not panic at wiring time")
		}
	}()
	e.guard.Op("noSuchOperation")
}

// enrollMFA gives the user an active TOTP factor.
func (e *revEnv) enrollMFA(userID uuid.UUID) {
	e.t.Helper()
	ctx := context.Background()
	f, err := e.q.CreateMFAFactor(ctx, store.CreateMFAFactorParams{
		ID: uuid.Must(uuid.NewV7()), UserID: userID, FactorType: "totp",
		EncryptedSecret: make([]byte, 32), EncryptionKeyVersion: 1,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.q.ActivateMFAFactor(ctx, store.ActivateMFAFactorParams{ID: f.ID, Step: 1}); err != nil {
		e.t.Fatal(err)
	}
}
