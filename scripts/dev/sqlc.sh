#!/usr/bin/env bash
# Runs sqlc (pinned as a Go tool in go.mod) inside WSL, where a C compiler
# is available. sqlc's PostgreSQL parser needs cgo, which Windows lacks here.
#
#   wsl -d Ubuntu-24.04 -- bash scripts/dev/sqlc.sh generate
#   wsl -d Ubuntu-24.04 -- bash scripts/dev/sqlc.sh vet
#
# Linux/macOS/CI with a C compiler can simply run: go tool sqlc generate
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
GO="${GO:-$(command -v go || echo "$HOME/sdk/go/bin/go")}"
CGO_ENABLED=1 exec "$GO" tool sqlc "$@"
