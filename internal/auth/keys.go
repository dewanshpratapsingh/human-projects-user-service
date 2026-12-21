package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Keyring holds the Ed25519 key used to sign new tokens and every public key
// still accepted for verification, indexed by key id (kid).
//
// Rotation (no downtime, no forced sign-outs):
//  1. Generate a new pair: go run ./cmd/admin jwt-keygen -kid <new>.
//  2. Deploy the new public key to every instance's JWT_PUBLIC_KEYS_DIR.
//  3. Switch JWT_ACTIVE_KID and JWT_PRIVATE_KEY_PATH to the new key.
//  4. Remove the old public key only after JWT_REFRESH_TTL has passed,
//     since refresh tokens signed with it stay valid until then.
type Keyring struct {
	activeKID string
	signer    ed25519.PrivateKey
	public    map[string]ed25519.PublicKey
}

var kidRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// NewKeyring builds a keyring. The active key's public half is added to
// the verification set automatically; if pubs already has an entry for
// activeKID it must match the private key.
func NewKeyring(activeKID string, signer ed25519.PrivateKey, pubs map[string]ed25519.PublicKey) (*Keyring, error) {
	if !kidRe.MatchString(activeKID) {
		return nil, errors.New("auth: active key id must match [A-Za-z0-9._-]{1,64}")
	}
	if len(signer) != ed25519.PrivateKeySize {
		return nil, errors.New("auth: signing key is not an Ed25519 private key")
	}
	own := signer.Public().(ed25519.PublicKey)
	set := make(map[string]ed25519.PublicKey, len(pubs)+1)
	for kid, pk := range pubs {
		if !kidRe.MatchString(kid) {
			return nil, fmt.Errorf("auth: invalid key id %q", kid)
		}
		if len(pk) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("auth: key %q is not an Ed25519 public key", kid)
		}
		set[kid] = pk
	}
	if existing, ok := set[activeKID]; ok && !existing.Equal(own) {
		return nil, fmt.Errorf("auth: public key %q does not match the active private key", activeKID)
	}
	set[activeKID] = own
	return &Keyring{activeKID: activeKID, signer: signer, public: set}, nil
}

// GenerateKeyring returns a keyring with a fresh random key. Only for
// development and tests: tokens do not survive a restart.
func GenerateKeyring(kid string) (*Keyring, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("auth: generate key: %w", err)
	}
	return NewKeyring(kid, priv, nil)
}

// LoadKeyring reads a PKCS#8 PEM private key and a directory of PKIX PEM
// public keys named <kid>.pem.
func LoadKeyring(activeKID, privateKeyPath, publicKeysDir string) (*Keyring, error) {
	priv, err := readPrivateKey(privateKeyPath)
	if err != nil {
		return nil, err
	}
	pubs := map[string]ed25519.PublicKey{}
	if publicKeysDir != "" {
		entries, err := os.ReadDir(publicKeysDir)
		if err != nil {
			return nil, fmt.Errorf("auth: read public keys: %w", err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".pem") {
				continue
			}
			kid := strings.TrimSuffix(e.Name(), ".pem")
			pk, err := readPublicKey(filepath.Join(publicKeysDir, e.Name()))
			if err != nil {
				return nil, err
			}
			pubs[kid] = pk
		}
	}
	return NewKeyring(activeKID, priv, pubs)
}

// ActiveKID returns the id of the signing key.
func (k *Keyring) ActiveKID() string { return k.activeKID }

// KIDs lists every key id accepted for verification, sorted.
func (k *Keyring) KIDs() []string {
	ids := make([]string, 0, len(k.public))
	for id := range k.public {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func (k *Keyring) publicKey(kid string) (ed25519.PublicKey, bool) {
	pk, ok := k.public[kid]
	return pk, ok
}

func readPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-configured JWT key path
	if err != nil {
		return nil, fmt.Errorf("auth: read private key: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("auth: private key file is not a PKCS#8 PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("auth: private key could not be parsed")
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("auth: private key is not Ed25519")
	}
	return priv, nil
}

func readPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // operator-configured JWT public key directory
	if err != nil {
		return nil, fmt.Errorf("auth: read public key: %w", err)
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("auth: %s is not a PKIX PEM public key", filepath.Base(path))
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("auth: %s could not be parsed", filepath.Base(path))
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("auth: %s is not an Ed25519 key", filepath.Base(path))
	}
	return pub, nil
}

// EncodeKeyPair returns PEM encodings of a key pair (used by jwt-keygen).
func EncodeKeyPair(priv ed25519.PrivateKey) (privatePEM, publicPEM []byte, err error) {
	p8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	pkix, err := x509.MarshalPKIXPublicKey(priv.Public())
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}), nil
}

// ExportActive returns PEM encodings of the active key pair. Used only by
// the key-generation command; the private key never leaves the process
// otherwise.
func (k *Keyring) ExportActive() (privatePEM, publicPEM []byte, err error) {
	return EncodeKeyPair(k.signer)
}

// KeyringFromConfig loads the configured keys. With no key paths set it
// returns a random ephemeral key and ephemeral=true; config validation
// already forbids that in staging and production, and callers must log it.
func KeyringFromConfig(activeKID, privateKeyPath, publicKeysDir string) (kr *Keyring, ephemeral bool, err error) {
	if privateKeyPath == "" && publicKeysDir == "" && activeKID == "" {
		kr, err = GenerateKeyring("ephemeral")
		return kr, true, err
	}
	if activeKID == "" || privateKeyPath == "" {
		return nil, false, errors.New("auth: JWT_ACTIVE_KID and JWT_PRIVATE_KEY_PATH must be set together")
	}
	kr, err = LoadKeyring(activeKID, privateKeyPath, publicKeysDir)
	return kr, false, err
}
