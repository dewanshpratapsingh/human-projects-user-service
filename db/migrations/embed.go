// Package migrations embeds the goose SQL migrations so cmd/migrate ships
// them inside the binary.
//
// Rules: forward-only fixes in production, expand-and-contract for changes
// that must work across a rolling deploy, and every migration has a Down
// that CI exercises.
package migrations

import "embed"

// FS holds every *.sql migration in this directory.
//
//go:embed *.sql
var FS embed.FS
