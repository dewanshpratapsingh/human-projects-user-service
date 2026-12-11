package auth

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"backend/internal/platform/apperr"
	"backend/internal/platform/testenv"
	"backend/internal/store"
)

type sessFixture struct {
	s      *Sessions
	tokens *TokenService
	clock  *clock
	pool   *pgxpool.Pool
	q      *store.Queries
	domain string
}

func newSessFixture(t *testing.T) *sessFixture {
	t.Helper()
	testenv.LockSchema(t, false)
	pool, err := pgxpool.New(context.Background(), testenv.DatabaseURL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	domain := testenv.UniqueDomain(t)
	testenv.CleanupUsers(t, domain)

	kr, err := GenerateKeyring("k1")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTokenService(kr, testCfg)
	if err != nil {
		t.Fatal(err)
	}
	// Real wall clock (the database uses now()); tests move it forward.
	c := &clock{t: time.Now().UTC()}
	ts.now = c.now
	return &sessFixture{s: NewSessions(pool, ts), tokens: ts, clock: c, pool: pool, q: store.New(pool), domain: domain}
}

func (f *sessFixture) user(t *testing.T, local string) store.User {
	t.Helper()
	u, err := f.q.CreateUser(context.Background(), store.CreateUserParams{
		ID: uuid.Must(uuid.NewV7()), Email: local + "@" + f.domain,
		PasswordHash: "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA", FullName: "Session Test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

var webClient = ClientInfo{
	Type: ClientWeb, DeviceName: "  Work   laptop ", UserAgent: "Mozilla/5.0\x00 (test)",
	IP: netip.MustParseAddr("::ffff:203.0.113.7"),
}

func (f *sessFixture) authState(t *testing.T, userID, sessionID uuid.UUID) store.GetAuthStateRow {
	t.Helper()
	st, err := f.q.GetAuthState(context.Background(), store.GetAuthStateParams{UserID: userID, SessionID: sessionID})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func TestStartSession(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	u := f.user(t, "start")

	pair, err := f.s.Start(ctx, u.ID, webClient)
	if err != nil {
		t.Fatal(err)
	}
	ac, err := f.tokens.VerifyAccess(pair.AccessToken)
	if err != nil || ac.UserID != u.ID || ac.SessionID != pair.SessionID || ac.TokenVersion != 1 || ac.AuthzVersion != 1 {
		t.Fatalf("access token: %+v %v", ac, err)
	}
	rc, err := f.tokens.VerifyRefresh(pair.RefreshToken)
	if err != nil || rc.SessionID != pair.SessionID || rc.FamilyID != pair.SessionID {
		t.Fatalf("refresh token: %+v %v", rc, err)
	}

	list, err := f.s.ListSessions(ctx, u.ID, pair.SessionID)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v %v", list, err)
	}
	got := list[0]
	if !got.Current || got.ClientType != ClientWeb || *got.DeviceName != "Work laptop" ||
		*got.UserAgent != "Mozilla/5.0 (test)" || *got.IP != "203.0.113.7" {
		t.Fatalf("session metadata not sanitized: %+v device=%q ua=%q ip=%q", got, *got.DeviceName, *got.UserAgent, *got.IP)
	}
	// Session lifetime is the refresh TTL (absolute timeout).
	if d := got.ExpiresAt.Sub(f.clock.t); d < testCfg.RefreshTTL-time.Minute || d > testCfg.RefreshTTL+time.Minute {
		t.Fatalf("session lifetime %v", d)
	}
}

func TestStartRejectsBadInputAndUnavailableAccounts(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	u := f.user(t, "bad")

	_, err := f.s.Start(ctx, u.ID, ClientInfo{Type: "tv", DeviceName: strings.Repeat("x", 101)})
	var ve *apperr.ValidationError
	if !errors.As(err, &ve) || len(ve.Fields) != 2 {
		t.Fatalf("want 2 field errors, got %v", err)
	}
	if _, err := f.s.Start(ctx, uuid.Must(uuid.NewV7()), webClient); !errors.Is(err, ErrAccountUnavailable) {
		t.Fatalf("unknown user: %v", err)
	}
	if _, err := f.q.UpdateUserStatus(ctx, store.UpdateUserStatusParams{ID: u.ID, Status: "disabled", ExpectedRowVersion: u.RowVersion}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Start(ctx, u.ID, webClient); !errors.Is(err, ErrAccountUnavailable) {
		t.Fatalf("disabled user: %v", err)
	}
}

func TestRefreshRotatesAndDetectsReuse(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	u := f.user(t, "rotate")
	first, err := f.s.Start(ctx, u.ID, webClient)
	if err != nil {
		t.Fatal(err)
	}

	f.clock.t = f.clock.t.Add(time.Minute)
	second, err := f.s.Refresh(ctx, first.RefreshToken, webClient)
	if err != nil {
		t.Fatal(err)
	}
	if second.RefreshToken == first.RefreshToken || second.AccessToken == first.AccessToken || second.SessionID != first.SessionID {
		t.Fatal("refresh did not rotate tokens within the same session")
	}

	// The legitimate chain continues.
	f.clock.t = f.clock.t.Add(time.Minute)
	third, err := f.s.Refresh(ctx, second.RefreshToken, webClient)
	if err != nil {
		t.Fatal(err)
	}

	// An attacker replays the first (rotated) token: reuse detected.
	if _, err := f.s.Refresh(ctx, first.RefreshToken, webClient); !errors.Is(err, ErrRefreshReused) {
		t.Fatalf("replayed token: %v", err)
	}
	// The whole family is dead, including the legitimate latest token ...
	if _, err := f.s.Refresh(ctx, third.RefreshToken, webClient); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("latest token after reuse: %v", err)
	}
	// ... and the session itself, so outstanding access tokens fail too.
	if st := f.authState(t, u.ID, first.SessionID); st.SessionRevokedAt == nil {
		t.Fatal("session not revoked after reuse")
	}
	var reason string
	if err := f.pool.QueryRow(ctx, "SELECT revoked_reason FROM auth_sessions WHERE id = $1", first.SessionID).Scan(&reason); err != nil || reason != reasonRefreshReuse {
		t.Fatalf("revoked_reason = %q, %v", reason, err)
	}
	// A security event is audited, without any token material.
	var n int
	var meta, actor string
	if err := f.pool.QueryRow(ctx, `SELECT count(*), max(metadata::text), max(actor_id::text) FROM audit_logs
		WHERE action = 'auth.refresh_reuse_detected' AND target_id = $1`, first.SessionID).Scan(&n, &meta, &actor); err != nil || n != 1 {
		t.Fatalf("audit rows = %d, %v", n, err)
	}
	// The token's owner is the actor; metadata holds no token material.
	if strings.Contains(meta, first.RefreshToken[:20]) || actor != u.ID.String() {
		t.Fatalf("audit metadata = %s, actor = %s", meta, actor)
	}
}

func TestConcurrentRefreshOneWinsOneIsReuse(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	u := f.user(t, "race")
	pair, err := f.s.Start(ctx, u.ID, webClient)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = f.s.Refresh(ctx, pair.RefreshToken, webClient)
		}()
	}
	wg.Wait()

	ok, reused := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, ErrRefreshReused):
			reused++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	// Strict rotation: the second concurrent use looks like theft. This is
	// why clients must serialize refresh calls.
	if ok != 1 || reused != 1 {
		t.Fatalf("want one success and one reuse, got ok=%d reused=%d", ok, reused)
	}
	if st := f.authState(t, u.ID, pair.SessionID); st.SessionRevokedAt == nil {
		t.Fatal("session should be revoked after concurrent reuse")
	}
}

func TestRefreshAfterLogoutIsRevokedNotReuse(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	u := f.user(t, "logout")
	pair, _ := f.s.Start(ctx, u.ID, webClient)

	if err := f.s.Logout(ctx, u.ID, pair.SessionID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.Logout(ctx, u.ID, pair.SessionID); err != nil {
		t.Fatalf("second logout must be a no-op: %v", err)
	}
	if _, err := f.s.Refresh(ctx, pair.RefreshToken, webClient); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("refresh after logout: %v", err)
	}
	var n int
	_ = f.pool.QueryRow(ctx, "SELECT count(*) FROM audit_logs WHERE action = 'auth.refresh_reuse_detected' AND target_id = $1", pair.SessionID).Scan(&n)
	if n != 0 {
		t.Fatal("logout followed by refresh raised a false reuse alarm")
	}
	if st := f.authState(t, u.ID, pair.SessionID); st.SessionRevokedAt == nil {
		t.Fatal("access token's session not revoked")
	}
}

func TestLogoutAll(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	u := f.user(t, "all")
	a, _ := f.s.Start(ctx, u.ID, webClient)
	b, _ := f.s.Start(ctx, u.ID, ClientInfo{Type: ClientMobile, DeviceName: "Phone"})

	if err := f.s.LogoutAll(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	for _, p := range []TokenPair{a, b} {
		if _, err := f.s.Refresh(ctx, p.RefreshToken, webClient); !errors.Is(err, ErrSessionRevoked) {
			t.Fatalf("refresh after logout-all: %v", err)
		}
		if st := f.authState(t, u.ID, p.SessionID); st.TokenVersion != 2 || st.SessionRevokedAt == nil {
			t.Fatalf("auth state after logout-all: %+v", st)
		}
	}
	if list, _ := f.s.ListSessions(ctx, u.ID, a.SessionID); len(list) != 0 {
		t.Fatalf("sessions still listed: %d", len(list))
	}
	// A new sign-in works and carries the new token version.
	c, err := f.s.Start(ctx, u.ID, webClient)
	if err != nil {
		t.Fatal(err)
	}
	if ac, _ := f.tokens.VerifyAccess(c.AccessToken); ac.TokenVersion != 2 {
		t.Fatalf("new session token version = %d", ac.TokenVersion)
	}
}

func TestRefreshRejectedWhenAccountChanges(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()

	u := f.user(t, "disabled")
	p, _ := f.s.Start(ctx, u.ID, webClient)
	if _, err := f.q.UpdateUserStatus(ctx, store.UpdateUserStatusParams{ID: u.ID, Status: "disabled", ExpectedRowVersion: u.RowVersion}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Refresh(ctx, p.RefreshToken, webClient); !errors.Is(err, ErrAccountUnavailable) {
		t.Fatalf("disabled user refresh: %v", err)
	}

	v := f.user(t, "pwchange")
	p2, _ := f.s.Start(ctx, v.ID, webClient)
	if err := f.q.UpdateUserPassword(ctx, store.UpdateUserPasswordParams{ID: v.ID, PasswordHash: "$argon2id$v=19$m=65536,t=3,p=2$bmV3$bmV3aGFzaA"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Refresh(ctx, p2.RefreshToken, webClient); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("refresh after password change: %v", err)
	}
}

func TestRefreshExpiry(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	u := f.user(t, "expiry")
	p, _ := f.s.Start(ctx, u.ID, webClient)

	f.clock.t = f.clock.t.Add(testCfg.RefreshTTL + time.Hour)
	if _, err := f.s.Refresh(ctx, p.RefreshToken, webClient); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired refresh: %v", err)
	}
}

func TestRefreshRowMustMatchClaims(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	a := f.user(t, "owner-a")
	b := f.user(t, "owner-b")
	pa, _ := f.s.Start(ctx, a.ID, webClient)
	pb, _ := f.s.Start(ctx, b.ID, webClient)

	// A validly signed token for A's session whose jti is not stored.
	tok, _, err := f.tokens.IssueRefresh(a.ID, pa.SessionID, pa.SessionID, 1, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Refresh(ctx, tok, webClient); !errors.Is(err, ErrRefreshInvalid) {
		t.Fatalf("unknown jti: %v", err)
	}

	// A validly signed token claiming A owns B's session.
	cross, _, _ := f.tokens.IssueRefresh(a.ID, pb.SessionID, pb.SessionID, 1, time.Time{})
	if _, err := f.s.Refresh(ctx, cross, webClient); !errors.Is(err, ErrRefreshInvalid) {
		t.Fatalf("cross-user session: %v", err)
	}

	if _, err := f.s.Refresh(ctx, "garbage", webClient); !errors.Is(err, ErrRefreshInvalid) {
		t.Fatalf("garbage token: %v", err)
	}
	if _, err := f.s.Refresh(ctx, pa.AccessToken, webClient); !errors.Is(err, ErrRefreshInvalid) {
		t.Fatalf("access token used as refresh: %v", err)
	}
}

func TestRevokeSpecificSession(t *testing.T) {
	f := newSessFixture(t)
	ctx := context.Background()
	a := f.user(t, "dev-a")
	b := f.user(t, "dev-b")
	laptop, _ := f.s.Start(ctx, a.ID, webClient)
	phone, _ := f.s.Start(ctx, a.ID, ClientInfo{Type: ClientMobile})
	other, _ := f.s.Start(ctx, b.ID, webClient)

	if err := f.s.RevokeSession(ctx, a.ID, other.SessionID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("revoking another user's session: %v", err)
	}
	if err := f.s.RevokeSession(ctx, a.ID, phone.SessionID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.RevokeSession(ctx, a.ID, phone.SessionID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("revoking twice: %v", err)
	}
	if _, err := f.s.Refresh(ctx, phone.RefreshToken, webClient); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("revoked device refresh: %v", err)
	}
	// The other device and the other user are unaffected.
	if _, err := f.s.Refresh(ctx, laptop.RefreshToken, webClient); err != nil {
		t.Fatalf("laptop session affected: %v", err)
	}
	if _, err := f.s.Refresh(ctx, other.RefreshToken, webClient); err != nil {
		t.Fatalf("other user's session affected: %v", err)
	}
	list, _ := f.s.ListSessions(ctx, a.ID, laptop.SessionID)
	if len(list) != 1 || list[0].ID != laptop.SessionID {
		t.Fatalf("sessions after revoke: %+v", list)
	}
}

func TestConcurrentRefreshAndLogoutDoNotDeadlock(t *testing.T) {
	f := newSessFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	u := f.user(t, "deadlock")

	for i := range 20 {
		p, err := f.s.Start(ctx, u.ID, webClient)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var refreshErr, logoutErr error
		wg.Add(2)
		go func() { defer wg.Done(); _, refreshErr = f.s.Refresh(ctx, p.RefreshToken, webClient) }()
		go func() { defer wg.Done(); logoutErr = f.s.Logout(ctx, u.ID, p.SessionID) }()
		wg.Wait()
		if logoutErr != nil {
			t.Fatalf("round %d logout: %v", i, logoutErr)
		}
		if refreshErr != nil && !errors.Is(refreshErr, ErrSessionRevoked) {
			t.Fatalf("round %d refresh: %v (a deadlock would surface as 40P01)", i, refreshErr)
		}
	}
}
