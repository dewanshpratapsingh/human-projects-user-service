package api

import _ "embed"

// Spec is the OpenAPI contract, embedded so tests in other packages can
// check code against it.
//
//go:embed openapi.yaml
var Spec []byte
