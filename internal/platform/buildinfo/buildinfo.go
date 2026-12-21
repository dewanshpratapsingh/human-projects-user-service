// Package buildinfo carries the build's version, set at link time:
//
//	go build -ldflags "-X backend/internal/platform/buildinfo.Version=v1.2.3 -X backend/internal/platform/buildinfo.Commit=abc123"
package buildinfo

// Set by the linker; "dev" for local builds.
var (
	Version = "dev"
	Commit  = "unknown"
)
