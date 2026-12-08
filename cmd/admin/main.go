// Command admin holds privileged operational tasks, kept out of the API
// binary: bootstrap-admin (one-time first super_admin) and key tooling.
// Implemented in Stage 20 (see docs/PLAN.md).
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "admin:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	_ = args
	fmt.Println("admin: not implemented yet (Stage 1 skeleton)")
	return nil
}
