package auth

import (
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"backend/internal/platform/apperr"
)

// ClientType distinguishes how refresh tokens are delivered: web clients
// get an HttpOnly cookie, mobile clients get the token in the body.
type ClientType string

// Client types.
const (
	ClientWeb    ClientType = "web"
	ClientMobile ClientType = "mobile"
)

// Valid reports whether c is a known client type.
func (c ClientType) Valid() bool { return c == ClientWeb || c == ClientMobile }

// ClientInfo describes the device a session belongs to. It is shown back to
// the user in the session list, so it is sanitized on the way in.
type ClientInfo struct {
	Type       ClientType
	DeviceName string     // user-supplied, optional
	UserAgent  string     // from the request, optional
	IP         netip.Addr // client IP resolved by the trusted-proxy middleware
}

const (
	maxDeviceNameRunes = 100
	maxUserAgentBytes  = 512
)

// normalize validates the client type and device name and trims the user
// agent. Only device_name and client_type come from the request body.
func (c ClientInfo) normalize() (ClientInfo, error) {
	var v apperr.Validator
	if !c.Type.Valid() {
		v.Add("/client_type", apperr.CodeInvalidValue, "client_type must be web or mobile")
	}
	name := norm.NFC.String(c.DeviceName)
	for _, r := range name {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			v.Add("/device_name", apperr.CodeInvalidFormat, "device_name contains invisible or control characters")
			break
		}
	}
	name = strings.Join(strings.Fields(name), " ")
	if utf8.RuneCountInString(name) > maxDeviceNameRunes {
		v.Add("/device_name", apperr.CodeTooLong, "device_name must be at most 100 characters")
	}
	if err := v.Err(); err != nil {
		return ClientInfo{}, err
	}
	c.DeviceName = name
	c.UserAgent = sanitizeUserAgent(c.UserAgent)
	if c.IP.IsValid() {
		c.IP = c.IP.Unmap()
	}
	return c, nil
}

// sanitizeUserAgent drops control characters and caps the length at a rune
// boundary. The header is attacker-controlled; it is stored for display only.
func sanitizeUserAgent(ua string) string {
	var b strings.Builder
	for _, r := range ua {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > maxUserAgentBytes {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func optAddr(a netip.Addr) *netip.Addr {
	if !a.IsValid() {
		return nil
	}
	return &a
}
