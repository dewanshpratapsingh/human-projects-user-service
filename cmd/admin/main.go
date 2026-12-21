// Command admin holds privileged operational tasks, kept out of the API
// binary.
//
//	admin jwt-keygen -kid 2026-12 [-dir keys]
//	    Create an Ed25519 key pair for signing JWTs (see auth.Keyring for rotation).
//
//	admin enc-keygen -version 1 [-dir keys/encryption]
//	    Create an AES-256 key for ENCRYPTION_KEYS_DIR (TOTP secrets, outbox payloads).
//
//	admin argon2-bench [-p 2] [-target 250ms] [-runs 5]
//	    Measure Argon2id cost on this machine to choose PASSWORD_HASH_*.
//
//	admin bootstrap-admin -email a@example.com -name "A Admin" [-password-stdin]
//	    Create the first super administrator (only while none exists).
//
// (see docs/PLAN.md).
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"backend/internal/auth"
	"backend/internal/mfa"
	"backend/internal/platform/config"
	"backend/internal/platform/database"
)

const usage = `usage: admin <command> [flags]

commands:
  argon2-bench     measure Argon2id hashing cost to choose PASSWORD_HASH_* settings
  bootstrap-admin  create the first super administrator (once)
  enc-keygen       create an AES-256 encryption key file
  jwt-keygen       create an Ed25519 JWT signing key pair`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "admin:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "jwt-keygen":
		return jwtKeygen(args[1:])
	case "bootstrap-admin":
		return bootstrapAdmin(args[1:])
	case "enc-keygen":
		return encKeygen(args[1:])
	case "argon2-bench":
		return argon2Bench(args[1:])
	default:
		return fmt.Errorf("unknown command %q\n\n%s", args[0], usage)
	}
}

// argon2Bench times a grid of OWASP-acceptable settings and marks those
// within the target latency. Run it on hardware like production's, with
// nothing else busy.
func argon2Bench(args []string) error {
	fs := flag.NewFlagSet("argon2-bench", flag.ContinueOnError)
	parallelism := fs.Uint("p", 2, "parallelism (lanes)")
	target := fs.Duration("target", 250*time.Millisecond, "acceptable hashing time per sign-in")
	runs := fs.Int("runs", 5, "hashes per setting (median is reported)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *parallelism < 1 || *parallelism > 16 || *runs < 1 {
		return errors.New("p must be 1..16 and runs at least 1")
	}

	fmt.Printf("CPU: %d logical cores, GOMAXPROCS=%d; target <= %v\n\n", runtime.NumCPU(), runtime.GOMAXPROCS(0), *target)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(w, "memory MiB\titerations\tparallelism\tmedian\t\t")

	type setting struct{ m, t uint32 }
	grid := []setting{
		{19456, 2}, {47104, 1}, {65536, 1}, {65536, 2}, {65536, 3},
		{131072, 1}, {131072, 2}, {131072, 3}, {262144, 1}, {262144, 2},
	}
	var best *setting
	for _, s := range grid {
		h, err := auth.NewHasher(s.m, s.t, uint8(*parallelism), 1)
		if err != nil {
			return err
		}
		var ds []time.Duration
		for range *runs {
			start := time.Now()
			if _, err := h.Hash(context.Background(), "benchmark-password"); err != nil {
				return err
			}
			ds = append(ds, time.Since(start))
		}
		slices.Sort(ds)
		med := ds[len(ds)/2]
		mark := ""
		if med <= *target {
			mark = "ok"
			// Prefer the costliest setting that still meets the target.
			if best == nil || uint64(s.m)*uint64(s.t) > uint64(best.m)*uint64(best.t) {
				cp := s
				best = &cp
			}
		}
		fmt.Fprintf(w, "%d\t%d\t%d\t%v\t%s\t\n", s.m/1024, s.t, *parallelism, med.Round(time.Millisecond), mark)
	}
	if err := w.Flush(); err != nil {
		return err
	}

	if best == nil {
		fmt.Println("\nNo setting met the target; use the OWASP minimum (19 MiB, t=2) and add CPU, or raise -target.")
		return nil
	}
	fmt.Printf("\nSuggested:\n  PASSWORD_HASH_MEMORY_KIB=%d\n  PASSWORD_HASH_ITERATIONS=%d\n  PASSWORD_HASH_PARALLELISM=%d\n",
		best.m, best.t, *parallelism)
	fmt.Println("Size PASSWORD_HASH_MAX_CONCURRENT so memory × concurrency fits the container's memory limit.")
	return nil
}

// jwtKeygen writes <dir>/private/<kid>.pem (0600) and <dir>/public/<kid>.pem.
// It never overwrites an existing key.
func jwtKeygen(args []string) error {
	fs := flag.NewFlagSet("jwt-keygen", flag.ContinueOnError)
	kid := fs.String("kid", "", "key id, e.g. 2026-12 (letters, digits, . _ -)")
	dir := fs.String("dir", "keys", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *kid == "" {
		return errors.New("-kid is required")
	}
	kr, err := auth.GenerateKeyring(*kid) // validates the kid
	if err != nil {
		return err
	}
	privPEM, pubPEM, err := kr.ExportActive()
	if err != nil {
		return err
	}

	privDir, pubDir := filepath.Join(*dir, "private"), filepath.Join(*dir, "public")
	for _, d := range []string{privDir, pubDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	privPath, pubPath := filepath.Join(privDir, *kid+".pem"), filepath.Join(pubDir, *kid+".pem")
	for _, p := range []string{privPath, pubPath} {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("%s already exists; choose a new -kid", p)
		}
	}
	if err := writeNew(privPath, privPEM, 0o600); err != nil {
		return err
	}
	if err := writeNew(pubPath, pubPEM, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s and %s\n\n", privPath, pubPath)
	fmt.Printf("JWT_ACTIVE_KID=%s\nJWT_PRIVATE_KEY_PATH=%s\nJWT_PUBLIC_KEYS_DIR=%s\n",
		*kid, filepath.ToSlash(privPath), filepath.ToSlash(pubDir))
	return nil
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode) //nolint:gosec // operator-chosen output path (admin jwt-keygen)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// encKeygen writes a new AES-256 key file for ENCRYPTION_KEYS_DIR. It never
// overwrites a key: rotate by adding version N+1 and setting
// ENCRYPTION_ACTIVE_KEY_VERSION; keep older files so existing data opens.
func encKeygen(args []string) error {
	fs := flag.NewFlagSet("enc-keygen", flag.ContinueOnError)
	version := fs.Int("version", 1, "key version (positive integer)")
	dir := fs.String("dir", "keys/encryption", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := mfa.WriteKeyFile(*dir, *version); err != nil {
		return err
	}
	fmt.Printf("wrote %s\nset ENCRYPTION_KEYS_DIR=%s and ENCRYPTION_ACTIVE_KEY_VERSION=%d\n",
		filepath.Join(*dir, fmt.Sprintf("v%d.key", *version)), *dir, *version)
	return nil
}

// bootstrapAdmin creates the first super administrator. The password is
// read from a hidden prompt, or with -password-stdin from standard input
// (for automation; never pass it as a flag or environment variable, where
// it would land in shell history and process listings).
func bootstrapAdmin(args []string) error {
	fs := flag.NewFlagSet("bootstrap-admin", flag.ContinueOnError)
	email := fs.String("email", "", "administrator e-mail (required)")
	name := fs.String("name", "", "administrator full name (required)")
	fromStdin := fs.Bool("password-stdin", false, "read the password from standard input")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" || *name == "" {
		return errors.New("-email and -name are required")
	}
	password, err := readPassword(*fromStdin)
	if err != nil {
		return err
	}

	ctx := context.Background()
	if env := config.Environment(os.Getenv("APP_ENV")); !env.IsDeployed() {
		if _, err := config.LoadDotEnv(".env"); err != nil {
			return err
		}
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	db, err := database.Open(ctx, cfg.Database, cfg.ServiceName+"-admin")
	if err != nil {
		return err
	}
	defer db.Close()
	hasher, err := auth.NewHasher(cfg.Password.MemoryKiB, cfg.Password.Iterations, cfg.Password.Parallelism, cfg.Password.MaxConcurrent)
	if err != nil {
		return err
	}
	b := auth.Bootstrapper{DB: db, Hasher: hasher, Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	if cfg.PasswordBreachCheck == "hibp" {
		b.Breach = auth.NewHIBPChecker("")
	}
	id, err := b.Run(ctx, auth.BootstrapInput{Email: *email, FullName: *name, Password: password})
	if errors.Is(err, auth.ErrAlreadyBootstrapped) {
		return errors.New("a super administrator already exists; grant further ones through the API")
	}
	if err != nil {
		return err
	}
	fmt.Printf("created super administrator %s\n", id)
	fmt.Println("next: sign in and enroll MFA (POST /v1/users/me/mfa/totp): role and permission changes require it")
	return nil
}

func readPassword(fromStdin bool) (string, error) {
	if fromStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("no terminal for the password prompt; use -password-stdin")
	}
	fmt.Fprint(os.Stderr, "Password: ")
	p1, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "Repeat password: ")
	p2, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(p1) != string(p2) {
		return "", errors.New("passwords do not match")
	}
	return string(p1), nil
}
