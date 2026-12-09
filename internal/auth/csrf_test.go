package auth

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestCSRF(t *testing.T) {
	c, err := NewCSRF([]byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	s1, s2 := uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	tok, err := c.Issue(s1)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Verify(s1, tok, tok) {
		t.Fatal("valid token rejected")
	}
	other, _ := c.Issue(s1)
	if other == tok {
		t.Fatal("tokens must be random")
	}

	cases := map[string]func() bool{
		"other session":  func() bool { return c.Verify(s2, tok, tok) },
		"header differs": func() bool { return c.Verify(s1, other, tok) },
		"missing header": func() bool { return c.Verify(s1, "", tok) },
		"missing cookie": func() bool { return c.Verify(s1, tok, "") },
		"forged mac":     func() bool { f := tok[:len(tok)-2] + "AA"; return c.Verify(s1, f, f) },
		"no dot":         func() bool { return c.Verify(s1, "abc", "abc") },
		"different secret signed": func() bool {
			c2, _ := NewCSRF([]byte(strings.Repeat("z", 32)))
			f, _ := c2.Issue(s1)
			return c.Verify(s1, f, f)
		},
	}
	for name, f := range cases {
		if f() {
			t.Errorf("%s: accepted", name)
		}
	}

	if _, err := NewCSRF([]byte("short")); err == nil {
		t.Error("short secret accepted")
	}
	if _, err := NewCSRF(nil); err != nil {
		t.Errorf("empty secret should generate one: %v", err)
	}
}
