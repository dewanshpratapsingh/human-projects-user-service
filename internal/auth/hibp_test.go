package auth

import (
	"context"
	"crypto/sha1" //nolint:gosec
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func sha1Hex(s string) string {
	sum := sha1.Sum([]byte(s)) //nolint:gosec
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func TestHIBPChecker(t *testing.T) {
	breached := sha1Hex("password123")
	padded := sha1Hex("only-padding-here")

	var gotPath, gotPadding, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotPadding, gotUA = r.URL.Path, r.Header.Get("Add-Padding"), r.Header.Get("User-Agent")
		// Real responses: SUFFIX:COUNT lines, padding entries with count 0.
		fmt.Fprintf(w, "0000000000000000000000000000000000A:3\r\n")
		fmt.Fprintf(w, "%s:52256179\r\n", breached[5:])
		fmt.Fprintf(w, "%s:0\r\n", padded[5:])
	}))
	defer srv.Close()
	h := NewHIBPChecker(srv.URL)
	ctx := context.Background()

	ok, err := h.IsBreached(ctx, "password123")
	if err != nil || !ok {
		t.Fatalf("breached password: %v %v", ok, err)
	}
	if gotPath != "/range/"+breached[:5] {
		t.Fatalf("request path %q leaks more than the 5-character prefix", gotPath)
	}
	if gotPadding != "true" || gotUA == "" || strings.Contains(gotUA, "backend") {
		t.Fatalf("headers: padding=%q ua=%q", gotPadding, gotUA)
	}

	// Lower-case suffix lines still match.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s:2\n", strings.ToLower(breached[5:]))
	}))
	defer srv2.Close()
	if ok, _ := NewHIBPChecker(srv2.URL).IsBreached(ctx, "password123"); !ok {
		t.Fatal("case-insensitive match failed")
	}

	if ok, err := h.IsBreached(ctx, "only-padding-here"); err != nil || ok {
		t.Fatalf("padding entry counted as breached: %v %v", ok, err)
	}
	if ok, err := h.IsBreached(ctx, "a-unique-long-passphrase-nobody-uses"); err != nil || ok {
		t.Fatalf("absent password: %v %v", ok, err)
	}
}

func TestHIBPCheckerFailures(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer srv.Close()
	if _, err := NewHIBPChecker(srv.URL).IsBreached(context.Background(), "x"); err == nil {
		t.Fatal("non-200 must be an error (caller decides fail-open)")
	}
	if _, err := NewHIBPChecker("http://127.0.0.1:1").IsBreached(context.Background(), "x"); err == nil {
		t.Fatal("unreachable service must be an error")
	}
}
