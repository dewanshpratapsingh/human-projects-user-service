# syntax=docker/dockerfile:1.7
# One image with every binary; the entrypoint picks the API, and the
# worker, migrate and admin jobs override the command:
#   docker run IMAGE                      -> api
#   docker run --entrypoint /app/worker IMAGE
#   docker run --entrypoint /app/migrate IMAGE up
# Base images are pinned by digest (update with the tag in the comment).

# golang:1.27.4-bookworm
FROM golang@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download && go mod verify
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    for cmd in api worker migrate admin; do \
      go build -ldflags "-s -w -X backend/internal/platform/buildinfo.Version=${VERSION} -X backend/internal/platform/buildinfo.Commit=${COMMIT}" \
        -o /out/$cmd ./cmd/$cmd || exit 1; \
    done

# gcr.io/distroless/static-debian12:nonroot (uid 65532, no shell, no package manager)
FROM gcr.io/distroless/static-debian12@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
WORKDIR /app
COPY --from=build /out/ /app/
ENV APP_ENV=production LOG_FORMAT=json
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/app/api"]
