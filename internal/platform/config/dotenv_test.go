package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDotEnv(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	content := strings.Join([]string{
		"# comment",
		"",
		"DOTENV_PLAIN=plain",
		"export DOTENV_EXPORTED=exported",
		`DOTENV_DOUBLE="with spaces"`,
		"DOTENV_SINGLE='single'",
		"DOTENV_URL=postgres://u:p@h:5433/db?sslmode=disable",
		"DOTENV_EMPTY=",
		"DOTENV_PRESET=from-file",
	}, "\n")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOTENV_PRESET", "from-process")
	for _, k := range []string{"DOTENV_PLAIN", "DOTENV_EXPORTED", "DOTENV_DOUBLE", "DOTENV_SINGLE", "DOTENV_URL", "DOTENV_EMPTY"} {
		k := k
		t.Cleanup(func() { os.Unsetenv(k) })
	}

	n, err := LoadDotEnv(path)
	if err != nil {
		t.Fatal(err)
	}
	if n != 6 {
		t.Errorf("set %d variables, want 6", n)
	}
	want := map[string]string{
		"DOTENV_PLAIN":    "plain",
		"DOTENV_EXPORTED": "exported",
		"DOTENV_DOUBLE":   "with spaces",
		"DOTENV_SINGLE":   "single",
		"DOTENV_URL":      "postgres://u:p@h:5433/db?sslmode=disable",
		"DOTENV_EMPTY":    "",
		"DOTENV_PRESET":   "from-process",
	}
	for k, v := range want {
		if got := os.Getenv(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}

func TestLoadDotEnvMissingFile(t *testing.T) {
	n, err := LoadDotEnv(filepath.Join(t.TempDir(), "nope"))
	if err != nil || n != 0 {
		t.Fatalf("missing file: n=%d err=%v", n, err)
	}
}

func TestLoadDotEnvMalformedDoesNotLeak(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	if err := os.WriteFile(path, []byte("this line has secret-value-xyz and no equals"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadDotEnv(path)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), "secret-value-xyz") {
		t.Fatalf("error leaks line content: %v", err)
	}
}

func TestFindRepoFile(t *testing.T) {
	p, err := FindRepoFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("FindRepoFile returned %s: %v", p, err)
	}
}
