package mfa_test

import (
	"bytes"
	"encoding/base32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"backend/internal/mfa"
)

// RFC 6238 appendix B, SHA-1, 8 digits truncated to the last 6.
func TestTOTPMatchesRFC6238(t *testing.T) {
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for unix, want := range map[int64]string{
		59: "287082", 1111111109: "081804", 1111111111: "050471",
		1234567890: "005924", 2000000000: "279037",
	} {
		got, err := mfa.Code(secret, time.Unix(unix, 0))
		if err != nil || got != want {
			t.Errorf("t=%d: %q %v, want %q", unix, got, err, want)
		}
	}
}

func TestTOTPVerifyWindow(t *testing.T) {
	secret, err := mfa.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	step := now.Unix() / 30
	for _, d := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		code, _ := mfa.Code(secret, now.Add(d))
		got, ok := mfa.Verify(secret, code, now)
		if !ok || got != step+int64(d/(30*time.Second)) {
			t.Errorf("offset %v: step %d ok=%v", d, got, ok)
		}
	}
	for _, d := range []time.Duration{-90 * time.Second, 90 * time.Second} {
		code, _ := mfa.Code(secret, now.Add(d))
		if _, ok := mfa.Verify(secret, code, now); ok {
			t.Errorf("offset %v accepted", d)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef", "12 456"} {
		if _, ok := mfa.Verify(secret, bad, now); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if len(secret) != 32 || strings.ContainsAny(secret, "=") {
		t.Errorf("secret %q: want 32 base32 chars (160 bits), unpadded", secret)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := mfa.NewRecoveryCodes()
	if err != nil || len(codes) != 10 {
		t.Fatalf("%v %v", codes, err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 14 || c[4] != '-' || c[9] != '-' || seen[c] {
			t.Fatalf("bad code %q", c)
		}
		seen[c] = true
		// Normalization accepts what users type.
		if mfa.HashRecoveryCode(strings.ToLower(strings.ReplaceAll(c, "-", " "))) != mfa.HashRecoveryCode(c) {
			t.Fatalf("normalization differs for %q", c)
		}
	}
}

func TestSecretBoxBindsKeyVersionAndContext(t *testing.T) {
	kr, err := mfa.GenerateKeyring(3)
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
	ct, ver, err := kr.Seal(plain, []byte("factor-a"))
	if err != nil || ver != 3 || bytes.Contains(ct, plain) {
		t.Fatalf("seal: v=%d err=%v", ver, err)
	}
	got, err := kr.Open(ct, ver, []byte("factor-a"))
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("open: %v", err)
	}
	if _, err := kr.Open(ct, ver, []byte("factor-b")); err == nil {
		t.Fatal("ciphertext moved to another factor decrypted")
	}
	if _, err := kr.Open(ct, 4, []byte("factor-a")); err == nil {
		t.Fatal("unknown key version accepted")
	}
	ct[len(ct)-1] ^= 1
	if _, err := kr.Open(ct, ver, []byte("factor-a")); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}

func TestKeyringFromDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := mfa.WriteKeyFile(dir, 1); err != nil {
		t.Fatal(err)
	}
	if err := mfa.WriteKeyFile(dir, 2); err != nil {
		t.Fatal(err)
	}
	if err := mfa.WriteKeyFile(dir, 2); err == nil {
		t.Fatal("existing key file overwritten")
	}
	old, err := mfa.LoadKeyring(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	ct, v, _ := old.Seal([]byte("secret"), nil)
	// Rotation: the new active version still opens data sealed under v1.
	cur, err := mfa.LoadKeyring(dir, 2)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cur.Open(ct, v, nil); err != nil || string(got) != "secret" {
		t.Fatalf("rotation: %v", err)
	}
	if _, ver, _ := cur.Seal([]byte("x"), nil); ver != 2 {
		t.Fatalf("active version %d", ver)
	}
	if _, err := mfa.LoadKeyring(dir, 9); err == nil {
		t.Fatal("missing active key accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "v5.key"), []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mfa.LoadKeyring(dir, 2); err == nil {
		t.Fatal("malformed key file accepted")
	}
}
