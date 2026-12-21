package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// LoadDotEnv sets variables from a KEY=VALUE file for local development.
// Variables already present in the process environment win, so real
// deployments (which never ship a .env) are unaffected. A missing file is
// not an error. Supported syntax: blank lines, # comments, optional
// "export " prefix, and values wrapped in single or double quotes.
//
// Returns the number of variables set.
func LoadDotEnv(path string) (int, error) {
	f, err := os.Open(path) //nolint:gosec // .env path chosen by the developer, development only
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("dotenv: %w", err)
	}
	defer f.Close()

	set := 0
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, val, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" || strings.ContainsAny(key, " \t") {
			// Never echo the line: it may contain a secret.
			return set, fmt.Errorf("dotenv: %s line %d: expected KEY=VALUE", filepath.Base(path), n)
		}
		val = unquote(strings.TrimSpace(val))
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, val); err != nil {
			return set, fmt.Errorf("dotenv: set %s: %w", key, err)
		}
		set++
	}
	if err := sc.Err(); err != nil {
		return set, fmt.Errorf("dotenv: %w", err)
	}
	return set, nil
}

func unquote(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

// FindRepoFile walks up from the working directory to the directory that
// holds go.mod and returns name joined to it. Used by tests and local tools
// to locate the repository's .env regardless of the package directory.
func FindRepoFile(name string) (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return filepath.Join(dir, name), nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod not found above working directory")
		}
		dir = parent
	}
}
