package auth

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // required by the HIBP range API; not used for security
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// HIBPChecker screens passwords with the Have I Been Pwned range API
// (k-anonymity): only the first 5 hex characters of the password's SHA-1
// leave this process. "Add-Padding" makes every response a similar size,
// so the prefix's popularity is not observable on the wire either.
// https://haveibeenpwned.com/API/v3#PwnedPasswords
type HIBPChecker struct {
	client  *http.Client
	baseURL string
}

// NewHIBPChecker returns a checker for the public API. baseURL is
// overridable for tests; empty means the real service.
func NewHIBPChecker(baseURL string) *HIBPChecker {
	if baseURL == "" {
		baseURL = "https://api.pwnedpasswords.com"
	}
	return &HIBPChecker{
		client:  &http.Client{Timeout: 3 * time.Second},
		baseURL: strings.TrimRight(baseURL, "/"),
	}
}

const maxHIBPResponse = 2 << 20 // padded responses are ~40 KB; generous cap

// IsBreached reports whether the password appears in the breach corpus.
func (h *HIBPChecker) IsBreached(ctx context.Context, password string) (bool, error) {
	sum := sha1.Sum([]byte(password)) //nolint:gosec
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := digest[:5], digest[5:]

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.baseURL+"/range/"+prefix, nil) //nolint:gosec // fixed HIBP base URL; prefix is 5 hex characters of a SHA-1
	if err != nil {
		return false, err
	}
	req.Header.Set("Add-Padding", "true")
	// Generic client name only: nothing about this deployment or the user.
	req.Header.Set("User-Agent", "password-breach-screening")

	resp, err := h.client.Do(req) //nolint:gosec // see above: not user-controlled
	if err != nil {
		return false, fmt.Errorf("auth: breach check: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("auth: breach check: unexpected status %d", resp.StatusCode)
	}

	sc := bufio.NewScanner(io.LimitReader(resp.Body, maxHIBPResponse))
	for sc.Scan() {
		s, countStr, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok || !strings.EqualFold(s, suffix) {
			continue
		}
		count, err := strconv.Atoi(countStr)
		if err != nil {
			return false, errors.New("auth: breach check: malformed response")
		}
		return count > 0, nil // padding entries have count 0
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("auth: breach check: %w", err)
	}
	return false, nil
}
