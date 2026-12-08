// Command api runs the HTTP API server.
//
// Stage 1 stub: configuration, database, router and graceful shutdown are
// wired in later stages (see docs/PLAN.md).
package main

import (
	"fmt"
	"os"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "api:", err)
		os.Exit(1)
	}
}

func run() error {
	fmt.Println("api: not implemented yet (Stage 1 skeleton)")
	return nil
}
