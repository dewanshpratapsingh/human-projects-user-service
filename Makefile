# Used by CI (Linux) and anyone with GNU make. On Windows without make,
# run the equivalent go commands shown in README.md.

GO        ?= go
BIN_DIR   := bin
PKGS      := ./...

.PHONY: help build run run-worker fmt vet lint test test-race test-integration openapi sqlc migrate-up migrate-down vuln tidy clean

help: ## List targets
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "%-18s %s\n", $$1, $$2}'

build: ## Build all binaries into bin/
	$(GO) build -trimpath -o $(BIN_DIR)/ ./cmd/...

run: ## Run the API locally
	$(GO) run ./cmd/api

run-worker: ## Run the outbox worker and clean-up job locally
	$(GO) run ./cmd/worker

fmt: ## Format code
	$(GO) fmt $(PKGS)

vet: ## go vet
	$(GO) vet $(PKGS)

lint: ## golangci-lint
	golangci-lint run

test: ## Unit tests
	$(GO) test $(PKGS)

test-race: ## Unit tests with race detector
	$(GO) test -race $(PKGS)

test-integration: ## Integration, security and concurrency suites (needs Docker)
	$(GO) test -race -tags=integration ./tests/...

openapi: ## Validate the OpenAPI contract
	$(GO) test ./api/

sqlc: ## Generate type-safe queries
	$(GO) tool sqlc generate

migrate-up: ## Apply migrations
	$(GO) run ./cmd/migrate up

migrate-down: ## Roll back one migration (dev only)
	$(GO) run ./cmd/migrate down

vuln: ## Vulnerability scan
	govulncheck $(PKGS)

tidy: ## Tidy and verify modules
	$(GO) mod tidy
	$(GO) mod verify

clean: ## Remove build output
	rm -rf $(BIN_DIR)
