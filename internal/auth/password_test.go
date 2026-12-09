package auth

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"

	"backend/internal/platform/apperr"
)

// Cheap parameters keep unit tests fast; one test uses production defaults.
func testHasher(t *testing.T, memoryKiB, iterations uint32) *Hasher {
	t.Helper()
	h, err := NewHasher(memoryKiB, iterations, 1, 4)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

var phcRe = regexp.MustCompile(`^\$argon2id\$v=19\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)

func TestHashAndVerify(t *testing.T) {
	h := testHasher(t, 1024, 1)
	ctx := context.Background()

	enc, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !phcRe.MatchString(enc) {
		t.Fatalf("not a PHC Argon2id string: %s", enc)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=1024,t=1,p=1$") {
		t.Fatalf("parameters not encoded: %s", enc)
	}

	ok, rehash, err := h.Verify(ctx, "correct horse battery staple", enc)
	if err != nil || !ok || rehash {
		t.Fatalf("Verify(correct) = %v, %v, %v", ok, rehash, err)
	}
	for _, wrong := range []string{"correct horse battery stapl", "Correct horse battery staple", "", "correct horse battery staple "} {
		if ok, _, err := h.Verify(ctx, wrong, enc); ok || err != nil {
			t.Errorf("Verify(%q) = %v, %v; want false, nil", wrong, ok, err)
		}
	}

	again, _ := h.Hash(ctx, "correct horse battery staple")
	if again == enc {
		t.Fatal("two hashes of the same password are identical: salt not random")
	}
}

func TestEncodingMatchesReferenceComputation(t *testing.T) {
	h := testHasher(t, 2048, 2)
	enc, err := h.Hash(context.Background(), "interop-check")
	if err != nil {
		t.Fatal(err)
	}
	p, salt, key, err := decodeHash(enc)
	if err != nil {
		t.Fatal(err)
	}
	want := argon2.IDKey([]byte("interop-check"), salt, 2, 2048, 1, 32)
	if string(key) != string(want) || p.MemoryKiB != 2048 || p.Iterations != 2 || p.Parallelism != 1 {
		t.Fatal("encoded hash does not match a direct argon2.IDKey computation")
	}
}

func TestProductionDefaults(t *testing.T) {
	if testing.Short() {
		t.Skip("uses 64 MiB per hash")
	}
	h, err := NewHasher(65536, 3, 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := h.Hash(context.Background(), "default parameters")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected encoding %s", enc)
	}
	if ok, _, err := h.Verify(context.Background(), "default parameters", enc); !ok || err != nil {
		t.Fatalf("verify: %v %v", ok, err)
	}
}

func TestNeedsRehashWhenParametersChange(t *testing.T) {
	ctx := context.Background()
	old := testHasher(t, 1024, 1)
	enc, _ := old.Hash(ctx, "upgrade me please")

	current := testHasher(t, 2048, 2)
	ok, rehash, err := current.Verify(ctx, "upgrade me please", enc)
	if err != nil || !ok || !rehash {
		t.Fatalf("old hash: match=%v rehash=%v err=%v; want true, true, nil", ok, rehash, err)
	}
	// A wrong password never asks for a rehash.
	if ok, rehash, _ := current.Verify(ctx, "wrong password!", enc); ok || rehash {
		t.Fatal("rehash requested for a failed match")
	}
	fresh, _ := current.Hash(ctx, "upgrade me please")
	if _, rehash, _ := current.Verify(ctx, "upgrade me please", fresh); rehash {
		t.Fatal("fresh hash flagged for rehash")
	}
}

func TestUnicodeNormalization(t *testing.T) {
	h := testHasher(t, 1024, 1)
	ctx := context.Background()
	enc, _ := h.Hash(ctx, "ﬁnance-2026") // "ﬁ" ligature
	if ok, _, _ := h.Verify(ctx, "finance-2026", enc); !ok {
		t.Fatal("NFKC-equivalent password rejected")
	}
	enc, _ = h.Hash(ctx, "Café au lait") // e + combining acute
	if ok, _, _ := h.Verify(ctx, "Café au lait", enc); !ok {
		t.Fatal("composed/decomposed forms differ")
	}
}

func TestMalformedHashesRejectedSafely(t *testing.T) {
	h := testHasher(t, 1024, 1)
	salt := "c2FsdHNhbHRzYWx0c2FsdA"                     // 16 bytes
	key := "aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g" // 32 bytes
	bad := []string{
		"",
		"plaintext",
		"$argon2i$v=19$m=1024,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=16$m=1024,t=1,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=1024,t=1$" + salt + "$" + key,
		"$argon2id$v=19$m=1024,t=1,p=1,x=2$" + salt + "$" + key,
		"$argon2id$v=19$m=1024,m=2048,t=1$" + salt + "$" + key,
		"$argon2id$v=19$m=4294967295,t=1,p=1$" + salt + "$" + key, // 4 TiB: must not allocate
		"$argon2id$v=19$m=1024,t=0,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=1024,t=1000000,p=1$" + salt + "$" + key,
		"$argon2id$v=19$m=1024,t=1,p=0$" + salt + "$" + key,
		"$argon2id$v=19$m=1024,t=1,p=1$!!!$" + key,
		"$argon2id$v=19$m=1024,t=1,p=1$c2FsdA$" + key,       // 4-byte salt
		"$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$aGFzaA", // 4-byte key
		"$argon2id$v=19$m=1024,t=1,p=1$" + salt + "$" + key + "$extra",
	}
	for _, enc := range bad {
		ok, rehash, err := h.Verify(context.Background(), "whatever-password", enc)
		if ok || rehash || !errors.Is(err, ErrMalformedHash) {
			t.Errorf("Verify(%q) = %v, %v, %v; want ErrMalformedHash", enc, ok, rehash, err)
		}
		if err != nil && strings.Contains(err.Error(), "argon2id$") {
			t.Errorf("error echoes the stored hash: %v", err)
		}
	}
}

func TestConcurrencyLimitHonoursContext(t *testing.T) {
	h, err := NewHasher(1024, 1, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.acquire(context.Background()); err != nil { // occupy the only slot
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := h.Hash(ctx, "blocked password"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded while slot is busy, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("did not return promptly on cancellation")
	}
	h.release()
	if _, err := h.Hash(context.Background(), "now it works"); err != nil {
		t.Fatalf("after release: %v", err)
	}
}

func TestVerifyDummyCostsAboutTheSame(t *testing.T) {
	h := testHasher(t, 8192, 2)
	ctx := context.Background()
	enc, _ := h.Hash(ctx, "a real password")

	median := func(f func()) time.Duration {
		var ds []time.Duration
		for range 7 {
			s := time.Now()
			f()
			ds = append(ds, time.Since(s))
		}
		for i := range ds { // insertion sort; 7 items
			for j := i; j > 0 && ds[j] < ds[j-1]; j-- {
				ds[j], ds[j-1] = ds[j-1], ds[j]
			}
		}
		return ds[len(ds)/2]
	}
	real := median(func() { h.Verify(ctx, "wrong password", enc) })
	dummy := median(func() { h.VerifyDummy(ctx, "wrong password") })
	if dummy < real/2 || dummy > real*2 {
		t.Fatalf("dummy verify %v vs real %v: timing would reveal unknown accounts", dummy, real)
	}
}

func TestNewHasherRejectsBadParameters(t *testing.T) {
	for _, c := range []struct {
		m, t uint32
		p    uint8
		n    int
	}{{0, 1, 1, 1}, {1024, 0, 1, 1}, {1024, 1, 0, 1}, {1024, 1, 1, 0}, {8, 1, 2, 1}} {
		if _, err := NewHasher(c.m, c.t, c.p, c.n); err == nil {
			t.Errorf("NewHasher(%+v) accepted", c)
		}
	}
}

// ---------------------------------------------------------------- policy

func TestValidatePassword(t *testing.T) {
	ok := []string{
		"12345678",
		"correct horse battery staple",
		strings.Repeat("a", 128),
		strings.Repeat("🔐", 128), // 128 characters, 512 bytes
		"pässwörd-ünïcode",
		"spaces   are fine",
	}
	for _, p := range ok {
		if err := ValidatePassword("/password", p, "jane@example.com"); err != nil {
			t.Errorf("ValidatePassword(%q): %v", p, err)
		}
	}

	bad := map[string]string{
		"":                        apperr.CodeRequired,
		"1234567":                 apperr.CodeTooShort,
		strings.Repeat("a", 129):  apperr.CodeTooLong,
		strings.Repeat("🔐", 129):  apperr.CodeTooLong,
		strings.Repeat("a", 5000): apperr.CodeTooLong,
		"tab\there-ok?":           apperr.CodeInvalidFormat,
		"null\x00byte-pw":         apperr.CodeInvalidFormat,
		"jane@example.com":        apperr.CodeInvalidValue,
		"JANE@Example.com":        apperr.CodeInvalidValue,
		"janejane":                "", // not equal to local part: allowed
		"jane":                    apperr.CodeTooShort,
		"\xff\xfe invalid utf8":   apperr.CodeInvalidFormat,
	}
	for p, wantCode := range bad {
		err := ValidatePassword("/password", p, "jane@example.com")
		if wantCode == "" {
			if err != nil {
				t.Errorf("ValidatePassword(%q): unexpected %v", p, err)
			}
			continue
		}
		var ve *apperr.ValidationError
		if !errors.As(err, &ve) || ve.Fields[0].Code != wantCode || ve.Fields[0].Field != "/password" {
			t.Errorf("ValidatePassword(%q) = %v, want code %s", p, err, wantCode)
			continue
		}
		if len(p) >= 8 && strings.Contains(err.Error()+ve.Fields[0].Message, p) {
			t.Errorf("error echoes the password %q", p)
		}
	}

	// Local part equality is checked too.
	if err := ValidatePassword("/password", "Jane.Smith", "jane.smith@example.com"); err == nil {
		t.Error("password equal to e-mail local part accepted")
	}
	// Length is counted after NFKC: 8 ligatures "ﬀ" become 16 characters.
	if err := ValidatePassword("/password", strings.Repeat("ﬀ", 4), ""); err != nil {
		t.Errorf("NFKC expansion should count: %v", err)
	}
}

func TestCheckPasswordLength(t *testing.T) {
	if CheckPasswordLength("") || CheckPasswordLength(strings.Repeat("x", 513)) {
		t.Fatal("pre-check accepted impossible input")
	}
	if !CheckPasswordLength("short") || !CheckPasswordLength(strings.Repeat("🔐", 128)) {
		t.Fatal("pre-check rejected possible input")
	}
}

type fakeBreach struct {
	breached bool
	err      error
	got      string
}

func (f *fakeBreach) IsBreached(_ context.Context, p string) (bool, error) {
	f.got = p
	return f.breached, f.err
}

func TestCheckBreached(t *testing.T) {
	ctx := context.Background()
	if err := CheckBreached(ctx, nil, "/password", "anything"); err != nil {
		t.Fatalf("nil checker: %v", err)
	}
	f := &fakeBreach{breached: true}
	if err := CheckBreached(ctx, f, "/new_password", "ﬁpassword"); !apperr.IsValidation(err) {
		t.Fatalf("breached password accepted: %v", err)
	}
	if f.got != "fipassword" {
		t.Fatalf("checker must see the normalized password, got %q", f.got)
	}
	boom := errors.New("upstream down")
	if err := CheckBreached(ctx, &fakeBreach{err: boom}, "/password", "x"); !errors.Is(err, boom) {
		t.Fatalf("checker error not returned: %v", err)
	}
}

// ---------------------------------------------------------------- benchmarks

// go test -run '^$' -bench . ./internal/auth/
func BenchmarkHashProductionDefaults(b *testing.B) {
	h, err := NewHasher(65536, 3, 2, 1)
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := h.Hash(ctx, "benchmark password"); err != nil {
			b.Fatal(err)
		}
	}
}
