# Used by CI (Linux) and anyone with GNU make. On Windows without make,
# run the equivalent go commands shown in README.md.

GO        ?= go
BIN_DIR   := bin
PKGS      := ./...

.PHONY: help build run run-worker docker-build load-baseline restore-drill fmt vet lint test test-race test-integration openapi sqlc migrate-up migrate-down vuln tidy clean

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

docker-build: ## Build the container image (needs Docker)
	docker build --build-arg VERSION=$$(git rev-parse --short HEAD) --build-arg COMMIT=$$(git rev-parse HEAD) -t backend:local .

load-baseline: ## Read-path load baseline against a running API (no k6 needed)
	$(GO) run ./tests/load/baseline -base $${BASE_URL:-http://localhost:8080} -c 50 -d 60s

restore-drill: ## Backup/restore drill (SOURCE_URL=owner URL, PG_BIN=matching client tools)
	scripts/ops/restore-drill.sh

clean: ## Remove build output
	rm -rf $(BIN_DIR)
