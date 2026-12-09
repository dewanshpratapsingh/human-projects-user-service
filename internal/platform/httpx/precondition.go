package httpx

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// ErrPreconditionRequired means If-Match is missing or not a list of
// entity tags (428 PRECONDITION_REQUIRED). "*" is refused too: lost-update
// protection needs the version the client actually read.
var ErrPreconditionRequired = errors.New("httpx: If-Match with an entity tag is required")

// CodePreconditionRequired is the problem code for ErrPreconditionRequired.
const CodePreconditionRequired = "PRECONDITION_REQUIRED"

// ETag formats a row version as a strong entity tag: "v12".
func ETag(version int64) string { return `"v` + strconv.FormatInt(version, 10) + `"` }

// IfMatchVersions parses If-Match into the row versions it names. Weak
// tags (W/"v1") and tags not of the form "vN" can never match under the
// strong comparison If-Match requires, so they are dropped; the result may
// then be empty, which the caller treats as a mismatch (412).
func IfMatchVersions(r *http.Request) ([]int64, error) {
	vals := r.Header.Values("If-Match")
	if len(vals) == 0 {
		return nil, ErrPreconditionRequired
	}
	var out []int64
	for _, v := range vals {
		for _, tag := range strings.Split(v, ",") {
			tag = strings.TrimSpace(tag)
			weak := strings.HasPrefix(tag, "W/")
			tag = strings.TrimPrefix(tag, "W/")
			if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
				return nil, ErrPreconditionRequired // "*" or malformed
			}
			if weak {
				continue
			}
			body := tag[1 : len(tag)-1]
			if !strings.HasPrefix(body, "v") {
				continue
			}
			n, err := strconv.ParseInt(body[1:], 10, 64)
			if err != nil || n < 1 {
				continue
			}
			out = append(out, n)
		}
	}
	return out, nil
}

// WritePreconditionRequired writes the 428 problem.
func WritePreconditionRequired(w http.ResponseWriter, r *http.Request) {
	WriteProblem(w, r, http.StatusPreconditionRequired, CodePreconditionRequired, "Precondition required",
		`send If-Match with the ETag from your last read, e.g. If-Match: "v3"`)
}
