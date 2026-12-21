package user

import (
	"strings"
	"testing"

	"backend/internal/platform/apperr"
)

func TestNormalizeEmail(t *testing.T) {
	ok := map[string]string{
		"jane@example.com":           "jane@example.com",
		"  Jane.Doe@Example.COM \n":  "Jane.Doe@example.com",  // local part kept, domain lowered
		"jane+news@example.com":      "jane+news@example.com", // plus tag kept
		"j.a.n.e@gmail.com":          "j.a.n.e@gmail.com",     // dots kept
		"o'brien@example.ie":         "o'brien@example.ie",
		"用户@例子.广告":                   "用户@xn--fsqu00a.xn--4rr70v",
		"josé@bücher.example":        "josé@xn--bcher-kva.example",
		"josé@example.com":          "josé@example.com", // NFC: e + combining acute -> é
		"a@sub.domain.example.co.uk": "a@sub.domain.example.co.uk",
		"x@xn--bcher-kva.example":    "x@xn--bcher-kva.example",
	}
	for in, want := range ok {
		got, err := NormalizeEmail(in)
		if err != nil {
			t.Errorf("NormalizeEmail(%q): unexpected error %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("NormalizeEmail(%q) = %q, want %q", in, got, want)
		}
	}

	bad := []string{
		"",
		"   ",
		"plainaddress",
		"@example.com",
		"jane@",
		"jane@@example.com",
		"jane@ex@ample.com",
		".jane@example.com",
		"jane.@example.com",
		"ja..ne@example.com",
		"jane doe@example.com",
		`"jane"@example.com`,
		"Jane <jane@example.com>",
		"jane@localhost",
		"jane@10.0.0.1",
		"jane@[10.0.0.1]",
		"jane@exa mple.com",
		"jane@-example.com",
		"jane@example..com",
		"jane\x00@example.com",
		"jane@exam_ple.com",
		strings.Repeat("a", 65) + "@example.com",
		"a@" + strings.Repeat("b", 250) + ".com",
	}
	for _, in := range bad {
		if got, err := NormalizeEmail(in); err == nil {
			t.Errorf("NormalizeEmail(%q) = %q, want error", in, got)
		} else if !apperr.IsValidation(err) {
			t.Errorf("NormalizeEmail(%q): want ValidationError, got %T", in, err)
		}
	}
}

func TestNormalizeEmailErrorDoesNotEchoInput(t *testing.T) {
	_, err := NormalizeEmail("secret-looking-value@@x")
	if err == nil || strings.Contains(err.Error(), "secret-looking-value") {
		t.Fatalf("error echoes input: %v", err)
	}
}

func TestNormalizeFullName(t *testing.T) {
	ok := map[string]string{
		"Jane Doe":               "Jane Doe",
		"  Jane   \t Doe  ":      "Jane Doe",
		"Zoë Ångström":           "Zoë Ångström",
		"Zoë":                   "Zoë",
		"李小龙":                    "李小龙",
		strings.Repeat("a", 150): strings.Repeat("a", 150),
	}
	for in, want := range ok {
		got, err := NormalizeFullName(in)
		if err != nil || got != want {
			t.Errorf("NormalizeFullName(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"",
		"   \t ",
		strings.Repeat("a", 151),
		"Jane\x00Doe",
		"Jane\x1bDoe",
		"evil\u202egnp.exe", // right-to-left override
		"zero\u200bwidth",   // zero-width space
	}
	for _, in := range bad {
		if got, err := NormalizeFullName(in); err == nil {
			t.Errorf("NormalizeFullName(%q) = %q, want error", in, got)
		}
	}
}
