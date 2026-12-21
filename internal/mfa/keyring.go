package mfa

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Keyring holds AES-256-GCM keys by version. Data is sealed with the
// active version; older versions stay available to open existing data
// (key rotation). Keys live outside PostgreSQL: one file per version,
// v<N>.key, holding 32 bytes in standard base64.
type Keyring struct {
	active int
	aeads  map[int]cipher.AEAD
}

var keyFileRe = regexp.MustCompile(`^v([1-9][0-9]{0,8})\.key$`)

// LoadKeyring reads every v<N>.key in dir; active must be among them.
func LoadKeyring(dir string, active int) (*Keyring, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("mfa: read keys dir: %w", err)
	}
	kr := &Keyring{active: active, aeads: map[int]cipher.AEAD{}}
	for _, e := range entries {
		m := keyFileRe.FindStringSubmatch(e.Name())
		if m == nil || e.IsDir() {
			continue
		}
		v, _ := strconv.Atoi(m[1])
		raw, err := os.ReadFile(filepath.Join(dir, e.Name())) //nolint:gosec // operator-configured key directory
		if err != nil {
			return nil, fmt.Errorf("mfa: read key v%d: %w", v, err)
		}
		key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(key) != 32 {
			return nil, fmt.Errorf("mfa: key v%d must be 32 bytes, base64", v)
		}
		if err := kr.add(v, key); err != nil {
			return nil, err
		}
	}
	if _, ok := kr.aeads[active]; !ok {
		return nil, fmt.Errorf("mfa: active key v%d not found in %s", active, dir)
	}
	return kr, nil
}

// GenerateKeyring returns a keyring with one random key (development and
// tests; secrets sealed with it are lost on restart).
func GenerateKeyring(version int) (*Keyring, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	kr := &Keyring{active: version, aeads: map[int]cipher.AEAD{}}
	return kr, kr.add(version, key)
}

// WriteKeyFile creates dir/v<version>.key with a new random key. It never
// overwrites an existing key.
func WriteKeyFile(dir string, version int) error {
	if version < 1 {
		return errors.New("mfa: key version must be at least 1")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, fmt.Sprintf("v%d.key", version)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // operator-chosen output directory (admin enc-keygen)
	if err != nil {
		return fmt.Errorf("mfa: create key file: %w", err)
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(key) + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	// Close reports a failed flush: a key file must never be silently partial.
	return f.Close()
}

func (k *Keyring) add(v int, key []byte) error {
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	k.aeads[v] = aead
	return nil
}

// ActiveVersion is the version new data is sealed with.
func (k *Keyring) ActiveVersion() int { return k.active }

// Seal encrypts plain with the active key. aad binds the ciphertext to
// its context (e.g. the factor id), so it cannot be moved to another row.
// The result is nonce || ciphertext.
func (k *Keyring) Seal(plain, aad []byte) ([]byte, int, error) {
	aead := k.aeads[k.active]
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, 0, err
	}
	return aead.Seal(nonce, nonce, plain, aad), k.active, nil
}

// ErrDecrypt hides why decryption failed.
var ErrDecrypt = errors.New("mfa: cannot decrypt")

// Open decrypts data sealed with key version v and the same aad.
func (k *Keyring) Open(sealed []byte, v int, aad []byte) ([]byte, error) {
	aead, ok := k.aeads[v]
	if !ok || len(sealed) < aead.NonceSize() {
		return nil, ErrDecrypt
	}
	n := aead.NonceSize()
	plain, err := aead.Open(nil, sealed[:n], sealed[n:], aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}
