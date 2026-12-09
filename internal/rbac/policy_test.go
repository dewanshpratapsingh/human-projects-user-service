package rbac_test

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"backend/api"
	"backend/internal/rbac"
)

type contractOp struct {
	id, method, path string
	bearer           bool
	scopes           []string
	hasScopes        bool
	mfa              bool
}

func contractOps(t *testing.T) []contractOp {
	t.Helper()
	var doc struct {
		Security []map[string]any                `yaml:"security"`
		Paths    map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(api.Spec, &doc); err != nil {
		t.Fatal(err)
	}
	var ops []contractOp
	for path, item := range doc.Paths {
		for method, node := range item {
			if method == "parameters" {
				continue
			}
			var op struct {
				ID       string            `yaml:"operationId"`
				Security *[]map[string]any `yaml:"security"`
				Scopes   *[]string         `yaml:"x-required-scopes"`
				MFA      bool              `yaml:"x-mfa-required"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			sec := doc.Security
			if op.Security != nil {
				sec = *op.Security
			}
			// Bearer is required when every alternative includes it.
			bearer := len(sec) > 0
			for _, alt := range sec {
				if _, ok := alt["bearerAuth"]; !ok {
					bearer = false
				}
			}
			c := contractOp{id: op.ID, method: strings.ToUpper(method), path: path, bearer: bearer, mfa: op.MFA}
			if op.Scopes != nil {
				c.hasScopes, c.scopes = true, *op.Scopes
			}
			ops = append(ops, c)
		}
	}
	return ops
}

// The policy table in code is exactly the contract's x-required-scopes and
// x-mfa-required, operation by operation, in both directions.
func TestPoliciesMatchContract(t *testing.T) {
	ops := contractOps(t)
	inContract := map[string]bool{}
	for _, op := range ops {
		where := op.method + " " + op.path + " (" + op.id + ")"
		inContract[op.id] = true
		p, ok := rbac.PolicyFor(op.id)
		if !ok {
			t.Errorf("%s: no policy", where)
			continue
		}
		if p.Operation != op.id || p.Method != op.method || p.Path != op.path {
			t.Errorf("%s: policy says %s %s (%s)", where, p.Method, p.Path, p.Operation)
		}
		if op.bearer != (p.Access != rbac.Public) {
			t.Errorf("%s: bearer=%v but access=%v", where, op.bearer, p.Access)
		}
		if op.bearer && !op.hasScopes {
			t.Errorf("%s: authenticated operation without x-required-scopes", where)
		}
		if !op.bearer && (op.hasScopes || op.mfa) {
			t.Errorf("%s: public operation declares scopes or MFA", where)
		}
		want := slices.Clone(op.scopes)
		got := make([]string, len(p.Scopes))
		for i, s := range p.Scopes {
			got[i] = string(s)
		}
		slices.Sort(want)
		slices.Sort(got)
		if !slices.Equal(want, got) {
			t.Errorf("%s: scopes code=%v contract=%v", where, got, want)
		}
		if (len(got) == 0) != (p.Access != rbac.Scoped) {
			t.Errorf("%s: access %v with scopes %v", where, p.Access, got)
		}
		if p.RequireMFA != op.mfa {
			t.Errorf("%s: MFA code=%v contract=%v", where, p.RequireMFA, op.mfa)
		}
		for _, s := range p.Scopes {
			if _, ok := rbac.Lookup(string(s)); !ok {
				t.Errorf("%s: unregistered scope %q", where, s)
			}
			// Self-service routes use :self scopes, admin routes never do.
			self := strings.HasSuffix(string(s), ":self")
			if self != strings.HasPrefix(op.path, "/v1/users/me") {
				t.Errorf("%s: scope %q on the wrong kind of route", where, s)
			}
		}
	}
	for _, p := range rbac.Policies() {
		if !inContract[p.Operation] {
			t.Errorf("policy %q has no operation in the contract", p.Operation)
		}
	}
}
