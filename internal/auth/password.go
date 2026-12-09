// Package auth implements authentication: password hashing, tokens,
// sessions and the sign-in flows built on them.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2Params are the cost parameters of an Argon2id hash.
type Argon2Params struct {
	MemoryKiB   uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

// Fixed parts of the encoding; changing them triggers a rehash.
const (
	defaultSaltLength = 16 // 128-bit salt (RFC 9106)
	defaultKeyLength  = 32 // 256-bit tag

	// Upper bounds accepted when decoding a stored hash, so a corrupted or
	// tampered row cannot make verification allocate unbounded memory.
	maxDecodeMemoryKiB = 1 << 21 // 2 GiB
	maxDecodeIter      = 100
	maxDecodeSaltLen   = 64
	maxDecodeKeyLen    = 128
	minDecodeSaltLen   = 8
	minDecodeKeyLen    = 16
)

// ErrMalformedHash means a stored value is not a valid Argon2id PHC string.
var ErrMalformedHash = errors.New("auth: malformed password hash")

// Hasher hashes and verifies passwords with Argon2id.
//
// Hashes use the PHC string format understood by other Argon2 libraries:
//
//	$argon2id$v=19$m=65536,t=3,p=2$<base64 salt>$<base64 hash>
//
// Each hash carries its own parameters, so raising the cost never breaks
// existing passwords; Verify reports when a hash should be upgraded.
type Hasher struct {
	params Argon2Params
	sem    chan struct{}
	dummy  string // hash of a random value, for unknown-account timing
}

// NewHasher validates params and returns a Hasher that runs at most
// maxConcurrent hashes at once.
func NewHasher(memoryKiB, iterations uint32, parallelism uint8, maxConcurrent int) (*Hasher, error) {
	p := Argon2Params{
		MemoryKiB:   memoryKiB,
		Iterations:  iterations,
		Parallelism: parallelism,
		SaltLength:  defaultSaltLength,
		KeyLength:   defaultKeyLength,
	}
	if p.MemoryKiB < 8*uint32(p.Parallelism) || p.Iterations < 1 || p.Parallelism < 1 {
		return nil, errors.New("auth: invalid Argon2 parameters")
	}
	if maxConcurrent < 1 {
		return nil, errors.New("auth: maxConcurrent must be at least 1")
	}
	h := &Hasher{params: p, sem: make(chan struct{}, maxConcurrent)}

	// The dummy hash makes verification for a non-existent account cost the
	// same as for a real one. Its input is random and discarded.
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, fmt.Errorf("auth: random: %w", err)
	}
	dummy, err := h.hash(secret[:])
	if err != nil {
		return nil, err
	}
	h.dummy = dummy
	return h, nil
}

// Params returns the parameters used for new hashes.
func (h *Hasher) Params() Argon2Params { return h.params }

// Hash returns the PHC-encoded Argon2id hash of a password. The password
// must already have passed ValidatePassword; it is NFKC-normalized here so
// equivalent Unicode spellings verify identically.
func (h *Hasher) Hash(ctx context.Context, password string) (string, error) {
	if err := h.acquire(ctx); err != nil {
		return "", err
	}
	defer h.release()
	return h.hash([]byte(normalizePassword(password)))
}

// Verify reports whether password matches encoded. needsRehash is true when
// the hash was made with different parameters than the current ones; the
// caller should then store a fresh Hash (only after a successful match).
func (h *Hasher) Verify(ctx context.Context, password, encoded string) (match, needsRehash bool, err error) {
	p, salt, want, err := decodeHash(encoded)
	if err != nil {
		return false, false, err
	}
	if err := h.acquire(ctx); err != nil {
		return false, false, err
	}
	defer h.release()

	got := argon2.IDKey([]byte(normalizePassword(password)), salt, p.Iterations, p.MemoryKiB, p.Parallelism, p.KeyLength)
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	return true, p != h.params, nil
}

// VerifyDummy spends the same effort as Verify and always fails. Call it
// when the account does not exist (or has no password) so response time
// does not reveal which e-mail addresses are registered.
func (h *Hasher) VerifyDummy(ctx context.Context, password string) {
	_, _, _ = h.Verify(ctx, password, h.dummy)
}

func (h *Hasher) hash(password []byte) (string, error) {
	salt := make([]byte, h.params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: random salt: %w", err)
	}
	key := argon2.IDKey(password, salt, h.params.Iterations, h.params.MemoryKiB, h.params.Parallelism, h.params.KeyLength)
	return encodeHash(h.params, salt, key), nil
}

// acquire waits for a hashing slot or for ctx to end.
func (h *Hasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("auth: waiting for password hashing slot: %w", ctx.Err())
	}
}

func (h *Hasher) release() { <-h.sem }

var b64 = base64.RawStdEncoding

func encodeHash(p Argon2Params, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, p.MemoryKiB, p.Iterations, p.Parallelism,
		b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decodeHash parses a PHC string strictly. Error messages never include
// the hash itself.
func decodeHash(s string) (Argon2Params, []byte, []byte, error) {
	var p Argon2Params
	parts := strings.Split(s, "$")
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return p, nil, nil, ErrMalformedHash
	}
	if parts[2] != "v="+strconv.Itoa(argon2.Version) {
		return p, nil, nil, ErrMalformedHash
	}

	seen := map[string]bool{}
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || seen[k] {
			return p, nil, nil, ErrMalformedHash
		}
		seen[k] = true
		n, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			return p, nil, nil, ErrMalformedHash
		}
		switch k {
		case "m":
			p.MemoryKiB = uint32(n)
		case "t":
			p.Iterations = uint32(n)
		case "p":
			if n > 255 {
				return p, nil, nil, ErrMalformedHash
			}
			p.Parallelism = uint8(n)
		default:
			return p, nil, nil, ErrMalformedHash
		}
	}
	if len(seen) != 3 ||
		p.Parallelism < 1 || p.Iterations < 1 || p.Iterations > maxDecodeIter ||
		p.MemoryKiB < 8*uint32(p.Parallelism) || p.MemoryKiB > maxDecodeMemoryKiB {
		return p, nil, nil, ErrMalformedHash
	}

	salt, err := b64.Strict().DecodeString(parts[4])
	if err != nil || len(salt) < minDecodeSaltLen || len(salt) > maxDecodeSaltLen {
		return p, nil, nil, ErrMalformedHash
	}
	key, err := b64.Strict().DecodeString(parts[5])
	if err != nil || len(key) < minDecodeKeyLen || len(key) > maxDecodeKeyLen {
		return p, nil, nil, ErrMalformedHash
	}
	p.SaltLength, p.KeyLength = uint32(len(salt)), uint32(len(key))
	return p, salt, key, nil
}
