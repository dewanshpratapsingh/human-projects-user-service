// Command migrate applies database schema migrations (goose).
//
// It runs as a separate deployment step with migration-owner credentials,
// never on API startup. Implemented in Stage 4 (see docs/PLAN.md).
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "migrate:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	_ = args
	fmt.Println("migrate: not implemented yet (Stage 1 skeleton)")
	return nil
}
