// Package api holds the OpenAPI contract. This test keeps the contract
// structurally sound in CI: every $ref resolves, operations are uniquely
// identified and documented, path parameters match their templates, and
// protected endpoints document their error responses.
package api

import (
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var httpMethods = []string{"get", "put", "post", "delete", "patch", "head", "options", "trace"}

func loadSpec(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("openapi.yaml is not valid YAML: %v", err)
	}
	return doc
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

// resolve follows a local JSON pointer such as "#/components/schemas/User".
func resolve(doc map[string]any, ref string) (any, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	var cur any = doc
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m := asMap(cur)
		if m == nil {
			return nil, false
		}
		next, ok := m[part]
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

// deref returns the target of a {$ref: ...} node, or the node itself.
func deref(doc map[string]any, v any) map[string]any {
	m := asMap(v)
	if ref, ok := m["$ref"].(string); ok {
		target, _ := resolve(doc, ref)
		return asMap(target)
	}
	return m
}

func walk(v any, fn func(map[string]any)) {
	switch n := v.(type) {
	case map[string]any:
		fn(n)
		for _, child := range n {
			walk(child, fn)
		}
	case []any:
		for _, child := range n {
			walk(child, fn)
		}
	}
}

type operation struct {
	path, method string
	op           map[string]any
	pathParams   []any
}

func operations(doc map[string]any) []operation {
	var ops []operation
	paths := asMap(doc["paths"])
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, p := range keys {
		item := asMap(paths[p])
		for _, m := range httpMethods {
			if op := asMap(item[m]); op != nil {
				ops = append(ops, operation{p, m, op, asSlice(item["parameters"])})
			}
		}
	}
	return ops
}

func TestSpecHeader(t *testing.T) {
	doc := loadSpec(t)
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.1.") {
		t.Errorf("openapi version = %q, want 3.1.x", v)
	}
	info := asMap(doc["info"])
	for _, k := range []string{"title", "version", "description"} {
		if info[k] == nil {
			t.Errorf("info.%s missing", k)
		}
	}
}

func TestAllRefsResolve(t *testing.T) {
	doc := loadSpec(t)
	walk(doc, func(n map[string]any) {
		ref, ok := n["$ref"].(string)
		if !ok {
			return
		}
		if _, found := resolve(doc, ref); !found {
			t.Errorf("unresolved $ref %q", ref)
		}
	})
	// Discriminator mappings are refs too.
	walk(doc, func(n map[string]any) {
		for _, v := range asMap(asMap(n["discriminator"])["mapping"]) {
			if ref, _ := v.(string); ref != "" {
				if _, found := resolve(doc, ref); !found {
					t.Errorf("unresolved discriminator mapping %q", ref)
				}
			}
		}
	})
}

func TestNoUnusedComponents(t *testing.T) {
	doc := loadSpec(t)
	used := map[string]bool{}
	walk(doc, func(n map[string]any) {
		if ref, ok := n["$ref"].(string); ok {
			used[ref] = true
		}
		for _, v := range asMap(asMap(n["discriminator"])["mapping"]) {
			if ref, _ := v.(string); ref != "" {
				used[ref] = true
			}
		}
	})
	for _, section := range []string{"schemas", "parameters", "responses", "headers"} {
		for name := range asMap(asMap(doc["components"])[section]) {
			ref := "#/components/" + section + "/" + name
			if !used[ref] {
				t.Errorf("unused component %s", ref)
			}
		}
	}
}

func TestOperations(t *testing.T) {
	doc := loadSpec(t)
	declaredTags := map[string]bool{}
	for _, tag := range asSlice(doc["tags"]) {
		declaredTags[asMap(tag)["name"].(string)] = true
	}
	schemes := asMap(asMap(doc["components"])["securitySchemes"])
	opIDPattern := regexp.MustCompile(`^[a-z][A-Za-z0-9]+$`)
	seen := map[string]string{}

	for _, o := range operations(doc) {
		where := strings.ToUpper(o.method) + " " + o.path

		id, _ := o.op["operationId"].(string)
		switch {
		case id == "":
			t.Errorf("%s: missing operationId", where)
		case !opIDPattern.MatchString(id):
			t.Errorf("%s: operationId %q is not lowerCamelCase", where, id)
		case seen[id] != "":
			t.Errorf("%s: operationId %q already used by %s", where, id, seen[id])
		}
		seen[id] = where

		if s, _ := o.op["summary"].(string); s == "" {
			t.Errorf("%s: missing summary", where)
		}
		tags := asSlice(o.op["tags"])
		if len(tags) == 0 {
			t.Errorf("%s: no tags", where)
		}
		for _, tag := range tags {
			if !declaredTags[tag.(string)] {
				t.Errorf("%s: tag %q not declared at top level", where, tag)
			}
		}

		// Security requirements must name declared schemes.
		for _, req := range asSlice(o.op["security"]) {
			for name := range asMap(req) {
				if schemes[name] == nil {
					t.Errorf("%s: unknown security scheme %q", where, name)
				}
			}
		}

		responses := asMap(o.op["responses"])
		if len(responses) == 0 {
			t.Errorf("%s: no responses", where)
		}
		hasSuccess := false
		for code, r := range responses {
			if !regexp.MustCompile(`^[1-5][0-9][0-9]$`).MatchString(code) {
				t.Errorf("%s: response key %q is not a status code", where, code)
			}
			if strings.HasPrefix(code, "2") {
				hasSuccess = true
			}
			if d, _ := deref(doc, r)["description"].(string); d == "" {
				t.Errorf("%s %s: response without description", where, code)
			}
		}
		if !hasSuccess {
			t.Errorf("%s: no 2xx response", where)
		}

		// Operations that inherit bearer auth must document 401 and 403.
		_, overrides := o.op["security"]
		if !overrides && strings.HasPrefix(o.path, "/v1/") {
			for _, code := range []string{"401", "403"} {
				if responses[code] == nil {
					t.Errorf("%s: authenticated endpoint must document %s", where, code)
				}
			}
		}
		// Anything with a request body must document 400.
		if o.op["requestBody"] != nil && responses["400"] == nil {
			t.Errorf("%s: has a request body but no 400 response", where)
		}
	}
}

func TestPathParametersMatchTemplates(t *testing.T) {
	doc := loadSpec(t)
	tmpl := regexp.MustCompile(`\{([^}]+)\}`)
	for _, o := range operations(doc) {
		where := strings.ToUpper(o.method) + " " + o.path
		var want []string
		for _, m := range tmpl.FindAllStringSubmatch(o.path, -1) {
			want = append(want, m[1])
		}
		var got []string
		for _, p := range append(slices.Clone(o.pathParams), asSlice(o.op["parameters"])...) {
			param := deref(doc, p)
			if param["in"] == "path" {
				got = append(got, param["name"].(string))
				if param["required"] != true {
					t.Errorf("%s: path parameter %v must be required", where, param["name"])
				}
			}
		}
		sort.Strings(want)
		sort.Strings(got)
		if !slices.Equal(want, got) {
			t.Errorf("%s: path parameters %v do not match template %v", where, got, want)
		}
	}
}

func TestErrorCodesUnique(t *testing.T) {
	doc := loadSpec(t)
	codeSchema, ok := resolve(doc, "#/components/schemas/ErrorCode")
	if !ok {
		t.Fatal("ErrorCode schema missing")
	}
	seen := map[string]bool{}
	for _, c := range asSlice(asMap(codeSchema)["enum"]) {
		s := c.(string)
		if seen[s] {
			t.Errorf("duplicate error code %s", s)
		}
		seen[s] = true
		if !regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`).MatchString(s) {
			t.Errorf("error code %s is not UPPER_SNAKE_CASE", s)
		}
	}
}

func TestErrorResponsesUseProblemJSON(t *testing.T) {
	doc := loadSpec(t)
	for name, r := range asMap(asMap(doc["components"])["responses"]) {
		content := asMap(asMap(r)["content"])
		if content == nil {
			continue
		}
		_, problem := content["application/problem+json"]
		_, plain := content["application/json"]
		isError := strings.Contains(name, "Error") || problem
		if isError && (!problem || plain) {
			t.Errorf("response %s: errors must use application/problem+json only", name)
		}
	}
}
