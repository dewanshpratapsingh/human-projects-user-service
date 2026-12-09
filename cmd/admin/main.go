// Command admin holds privileged operational tasks, kept out of the API
// binary.
//
//	admin argon2-bench [-p 2] [-target 250ms] [-runs 5]
//	    Measure Argon2id cost on this machine to choose PASSWORD_HASH_*.
//
// bootstrap-admin (one-time first super_admin) and key tooling arrive in
// later stages (see docs/PLAN.md).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"slices"
	"text/tabwriter"
	"time"

	"backend/internal/auth"
)

const usage = `usage: admin <command> [flags]

commands:
  argon2-bench   measure Argon2id hashing cost to choose PASSWORD_HASH_* settings`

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
