package exposure

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests for the documented exposure contract:
// undeclared vs sensitive findings, deterministic output,
// empty/degenerate input, and the guarantee that no response
// value (secret or otherwise) ever lands in a report.
// Everything is offline against synthetic specs and exchanges.

// hardeningSpec builds a one-operation spec whose GET path
// declares schema as its 200 application/json response.
func hardeningSpec(path string, schema map[string]any) map[string]any {
	return map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			path: map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{"schema": schema},
							},
						},
					},
				},
			},
		},
	}
}

func hardeningObjectSchema(properties map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": properties}
}

// hardeningKinds indexes findings by (field path, kind) and
// fails on a duplicate pair, which the dedup contract forbids.
func hardeningKinds(t *testing.T, report ExposureReport) map[[2]string]models.ExposureFinding {
	t.Helper()
	kinds := make(map[[2]string]models.ExposureFinding, len(report.Findings))
	for _, finding := range report.Findings {
		key := [2]string{finding.FieldPath, finding.Kind}
		if _, dup := kinds[key]; dup {
			t.Fatalf("duplicate finding for %v in %+v", key, report.Findings)
		}
		kinds[key] = finding
	}
	return kinds
}

func TestHardeningEmptyInputs(t *testing.T) {
	// No exchanges at all, with and without a spec: a zero
	// report with non-nil (empty) slices, never a panic.
	for _, tc := range []struct {
		name      string
		exchanges []models.Exchange
		spec      map[string]any
	}{
		{"nil exchanges, nil spec", nil, nil},
		{"empty exchanges, spec", []models.Exchange{}, spec()},
		{"nil exchanges, empty spec", nil, map[string]any{}},
	} {
		report := ScanExchanges(tc.exchanges, tc.spec)
		if report.Scanned != 0 || report.SkippedNonJSON != 0 || report.SkippedNon2xx != 0 {
			t.Fatalf("%s: counters = %+v, want all zero", tc.name, report)
		}
		if report.Findings == nil || len(report.Findings) != 0 {
			t.Fatalf("%s: findings = %v, want empty non-nil", tc.name, report.Findings)
		}
		if report.OperationsWithoutSchema == nil || len(report.OperationsWithoutSchema) != 0 {
			t.Fatalf("%s: operations without schema = %v, want empty non-nil",
				tc.name, report.OperationsWithoutSchema)
		}
	}

	// Degenerate 2xx bodies: valid JSON scalars and empty
	// containers scan clean; an empty body is not JSON.
	for _, body := range []string{`{}`, `[]`, `null`, `42`, `"text"`, `true`, "  { }  "} {
		report := ScanExchanges([]models.Exchange{defaultExchange(body)}, spec())
		if report.Scanned != 1 || len(report.Findings) != 0 {
			t.Fatalf("body %q: report = %+v, want scanned=1, no findings", body, report)
		}
	}
	report := ScanExchanges([]models.Exchange{defaultExchange("")}, spec())
	if report.Scanned != 0 || report.SkippedNonJSON != 1 || len(report.Findings) != 0 {
		t.Fatalf("empty body: report = %+v, want skipped_non_json=1", report)
	}

	// Empty names and empty schemas are inert, not sensitive
	// and not declared.
	if got := FieldNameTokens(""); len(got) != 0 {
		t.Fatalf("FieldNameTokens(\"\") = %v, want empty", got)
	}
	if IsSensitiveName("") || IsSensitiveName("___") {
		t.Fatal("empty/separator-only name reported sensitive")
	}
	if got := ResponseFieldPairs(nil); len(got) != 0 {
		t.Fatalf("ResponseFieldPairs(nil) = %v, want empty", got)
	}
	if got := DeclaredFieldPairs(map[string]any{}, nil); len(got) != 0 {
		t.Fatalf("DeclaredFieldPairs(empty) = %v, want empty", got)
	}
	op := models.Operation{Method: "GET", Path: "/api/users"}
	if got := ResponseSchema(nil, op, 200); got != nil {
		t.Fatalf("ResponseSchema(nil spec) = %v, want nil", got)
	}
	if got := ResponseSchema(map[string]any{}, op, 200); got != nil {
		t.Fatalf("ResponseSchema(empty spec) = %v, want nil", got)
	}
}

func TestHardeningSensitiveNameVariants(t *testing.T) {
	// Case, separators and camelCase humps must not hide a
	// sensitive token; concatenated spellings in the token
	// set match as single tokens.
	for _, name := range []string{
		"PASSWORD", "PasswordHash", "authToken", "x-api-key",
		"apiKey", "apikey", "privatekey", "creditcard",
		"cardnumber", "user_pin", "otpCode", "saltValue",
		"ibanNumber", "cvv", "user.password",
	} {
		if !IsSensitiveName(name) {
			t.Fatalf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	// Whole-token matching: substrings and lone api/key
	// halves stay clean.
	for _, name := range []string{
		"author", "shipping", "api", "key", "monkey",
		"keynote", "apiary", "hashtag", "secretary", "pinner",
	} {
		if IsSensitiveName(name) {
			t.Fatalf("IsSensitiveName(%q) = true, want false", name)
		}
	}
}

func TestHardeningFieldNameTokensEdges(t *testing.T) {
	cases := map[string][]string{
		"___":         {},
		"-api--key-":  {"api", "key"},
		"oauth2Token": {"oauth2", "token"},
		"a1B2":        {"a1", "b2"},
		"user.secret": {"user", "secret"},
		"ABCDef":      {"abcdef"},
	}
	for name, want := range cases {
		if got := FieldNameTokens(name); !reflect.DeepEqual(got, want) {
			t.Fatalf("FieldNameTokens(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestHardeningUndeclaredAndSensitiveInArrays(t *testing.T) {
	// Root array: element fields live under "[*]". A field
	// that is both undeclared and sensitive yields both
	// kinds at the same path; a merely undeclared field
	// yields one.
	arraySpec := hardeningSpec("/api/users", map[string]any{
		"type": "array",
		"items": hardeningObjectSchema(map[string]any{
			"id":   map[string]any{"type": "integer"},
			"name": map[string]any{"type": "string"},
		}),
	})
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/users", 200,
			`[{"id": 1, "name": "alice", "role": "admin", "password": "canary"}]`),
	}, arraySpec)
	kinds := hardeningKinds(t, report)
	if len(kinds) != 3 {
		t.Fatalf("findings = %+v, want 3", report.Findings)
	}
	for _, key := range [][2]string{
		{"[*].role", "undeclared_field"},
		{"[*].password", "undeclared_field"},
		{"[*].password", "sensitive_field"},
	} {
		finding, ok := kinds[key]
		if !ok {
			t.Fatalf("findings = %+v, missing %v", report.Findings, key)
		}
		if finding.Declared == nil || *finding.Declared {
			t.Fatalf("%v declared = %v, want false", key, finding.Declared)
		}
		if finding.Operation != "GET /api/users" || finding.Occurrences != 1 {
			t.Fatalf("%v finding = %+v", key, finding)
		}
	}

	// Named array: the path joins as users[*].<field>, and a
	// declared sensitive element field is sensitive-only.
	namedSpec := hardeningSpec("/api/team", hardeningObjectSchema(map[string]any{
		"users": map[string]any{
			"type": "array",
			"items": hardeningObjectSchema(map[string]any{
				"email": map[string]any{"type": "string"},
				"token": map[string]any{"type": "string"},
			}),
		},
	}))
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/team", 200,
			`{"users": [{"email": "a@b.c", "token": "canary", "ssn": "canary"}]}`),
	}, namedSpec)
	kinds = hardeningKinds(t, report)
	if len(kinds) != 3 {
		t.Fatalf("findings = %+v, want 3", report.Findings)
	}
	if finding := kinds[[2]string{"users[*].token", "sensitive_field"}]; finding.Declared == nil || !*finding.Declared {
		t.Fatalf("declared token finding = %+v, want declared=true", finding)
	}
	if _, ok := kinds[[2]string{"users[*].token", "undeclared_field"}]; ok {
		t.Fatalf("declared token also flagged undeclared: %+v", report.Findings)
	}
	for _, kind := range []string{"undeclared_field", "sensitive_field"} {
		if _, ok := kinds[[2]string{"users[*].ssn", kind}]; !ok {
			t.Fatalf("findings = %+v, missing users[*].ssn %s", report.Findings, kind)
		}
	}
}

func TestHardeningDeclaredMatchingIsExactAndScoped(t *testing.T) {
	// Declared-ness is exact-name and path-scoped: the spec
	// declares owner.email, so a top-level email and an
	// owner.name are both undeclared, and Email does not
	// match a declared email.
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:3000/api/things/42", 200,
			`{"id": 42, "email": "a@b.c", "owner": {"email": "a@b.c", "name": "alice"}}`),
	}, spec())
	kinds := hardeningKinds(t, report)
	if len(kinds) != 2 {
		t.Fatalf("findings = %+v, want exactly email + owner.name undeclared", report.Findings)
	}
	for _, path := range []string{"email", "owner.name"} {
		if _, ok := kinds[[2]string{path, "undeclared_field"}]; !ok {
			t.Fatalf("findings = %+v, missing %s undeclared_field", report.Findings, path)
		}
	}

	report = ScanExchanges([]models.Exchange{
		defaultExchange(`{"id": 6, "Email": "a@b.c"}`),
	}, spec())
	kinds = hardeningKinds(t, report)
	if len(kinds) != 1 {
		t.Fatalf("findings = %+v, want only Email undeclared", report.Findings)
	}
	if _, ok := kinds[[2]string{"Email", "undeclared_field"}]; !ok {
		t.Fatalf("findings = %+v, missing Email undeclared_field", report.Findings)
	}
}

func TestHardeningAllOfMergesDeclaredFields(t *testing.T) {
	// allOf branches merge: a field declared by any branch
	// (or a sibling properties block) counts as declared.
	allOfSpec := hardeningSpec("/api/merged", map[string]any{
		"allOf": []any{
			hardeningObjectSchema(map[string]any{"id": map[string]any{"type": "integer"}}),
			hardeningObjectSchema(map[string]any{"name": map[string]any{"type": "string"}}),
		},
		"properties": map[string]any{"email": map[string]any{"type": "string"}},
	})
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/merged", 200,
			`{"id": 1, "name": "alice", "email": "a@b.c", "role": "admin"}`),
	}, allOfSpec)
	kinds := hardeningKinds(t, report)
	if len(kinds) != 1 {
		t.Fatalf("findings = %+v, want only role undeclared", report.Findings)
	}
	if _, ok := kinds[[2]string{"role", "undeclared_field"}]; !ok {
		t.Fatalf("findings = %+v, missing role undeclared_field", report.Findings)
	}
}

func TestHardeningEmptyDeclaredSchemaVersusUnknown(t *testing.T) {
	// A schema that declares no properties is still a
	// declared schema: every returned field is undeclared,
	// and the operation is NOT listed as schema-less. That
	// is the opposite of the unknown (no schema) case.
	emptySpec := hardeningSpec("/api/empty", hardeningObjectSchema(map[string]any{}))
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/empty", 200, `{"id": 1}`),
	}, emptySpec)
	kinds := hardeningKinds(t, report)
	if len(kinds) != 1 {
		t.Fatalf("findings = %+v, want id undeclared", report.Findings)
	}
	if _, ok := kinds[[2]string{"id", "undeclared_field"}]; !ok {
		t.Fatalf("findings = %+v, missing id undeclared_field", report.Findings)
	}
	if len(report.OperationsWithoutSchema) != 0 {
		t.Fatalf("operations without schema = %v, want none", report.OperationsWithoutSchema)
	}

	// An operation the spec does not describe at all is
	// unknown, not clean: only the sensitive scan runs,
	// declared stays nil, and plain extra fields are not
	// called undeclared.
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/not-in-spec", 200,
			`{"role": "admin", "password": "canary"}`),
	}, spec())
	kinds = hardeningKinds(t, report)
	if len(kinds) != 1 {
		t.Fatalf("findings = %+v, want only password sensitive", report.Findings)
	}
	finding := kinds[[2]string{"password", "sensitive_field"}]
	if finding.Operation != "unknown" || finding.Declared != nil {
		t.Fatalf("unknown-operation finding = %+v, want operation=unknown declared=nil", finding)
	}
	if len(report.OperationsWithoutSchema) != 0 {
		t.Fatalf("operations without schema = %v, want none for unknown operation",
			report.OperationsWithoutSchema)
	}
}

func TestHardeningResponseSchemaFallbacks(t *testing.T) {
	// Lookup order is exact status, then "2xx", then
	// "default"; application/*+json counts as JSON.
	fallbackSpec := map[string]any{
		"paths": map[string]any{
			"/api/items": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"201": map[string]any{
							"content": map[string]any{
								"application/*+json": map[string]any{
									"schema": map[string]any{"type": "object", "title": "vendor"},
								},
							},
						},
						"default": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{"type": "object", "title": "default"},
								},
							},
						},
					},
				},
			},
		},
	}
	op := models.Operation{Method: "GET", Path: "/api/items"}
	if got := ResponseSchema(fallbackSpec, op, 201); got["title"] != "vendor" {
		t.Fatalf("201 schema = %v, want the application/*+json schema", got)
	}
	if got := ResponseSchema(fallbackSpec, op, 200); got["title"] != "default" {
		t.Fatalf("200 schema = %v, want the default schema", got)
	}
	// Method lookup is case-insensitive on the spec side.
	lower := models.Operation{Method: "get", Path: "/api/items"}
	if got := ResponseSchema(fallbackSpec, lower, 201); got["title"] != "vendor" {
		t.Fatalf("lowercase method schema = %v, want vendor", got)
	}
}

func TestHardeningStatusAndJSONBoundaries(t *testing.T) {
	// 200..299 scan; 199 and 300 do not, whatever the body.
	var exchanges []models.Exchange
	for _, status := range []int{199, 200, 201, 204, 299, 300} {
		exchanges = append(exchanges, exchange("alice", "GET",
			"http://127.0.0.1:8888/api/boundary", status, `{"password": "canary"}`))
	}
	report := ScanExchanges(exchanges, nil)
	if report.Scanned != 4 || report.SkippedNon2xx != 2 || report.SkippedNonJSON != 0 {
		t.Fatalf("report = %+v, want scanned=4 skipped_non_2xx=2", report)
	}
	kinds := hardeningKinds(t, report)
	finding := kinds[[2]string{"password", "sensitive_field"}]
	if finding.Occurrences != 4 {
		t.Fatalf("occurrences = %d, want 4 (one per scanned exchange)", finding.Occurrences)
	}

	// Malformed JSON in a 2xx is skipped, never scanned:
	// truncated, bad value, and trailing extra data.
	for _, body := range []string{`{`, `{"a":}`, `{} {}`, `{"password": "x"} garbage`} {
		report := ScanExchanges([]models.Exchange{defaultExchange(body)}, spec())
		if report.Scanned != 0 || report.SkippedNonJSON != 1 || len(report.Findings) != 0 {
			t.Fatalf("body %q: report = %+v, want skipped_non_json=1, no findings", body, report)
		}
	}
}

func TestHardeningDuplicateKeysAndDocumentOrder(t *testing.T) {
	// Response pairs follow document order, depth-first,
	// with array elements under "[*]".
	body, err := jsonx.Parse([]byte(`{"b": {"y": 1, "x": 2}, "a": [{"id": 1}, {"id": 2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []FieldPair{
		{"", "b"}, {"b", "y"}, {"b", "x"},
		{"", "a"}, {"a[*]", "id"}, {"a[*]", "id"},
	}
	if got := ResponseFieldPairs(body); !reflect.DeepEqual(got, want) {
		t.Fatalf("pairs = %v, want %v", got, want)
	}

	// A duplicated JSON key is one field, seen once.
	report := ScanExchanges([]models.Exchange{
		defaultExchange(`{"id": 1, "role": "user", "role": "admin"}`),
	}, spec())
	kinds := hardeningKinds(t, report)
	if len(kinds) != 1 {
		t.Fatalf("findings = %+v, want one role finding", report.Findings)
	}
	if got := kinds[[2]string{"role", "undeclared_field"}].Occurrences; got != 1 {
		t.Fatalf("occurrences = %d, want 1 for a duplicated key in one exchange", got)
	}
}

func TestHardeningDeterministicOutput(t *testing.T) {
	// Two schema-less operations plus the dashboard, seen by
	// three identities in non-sorted order. Repeated scans
	// must be byte-identical in structure (map iteration
	// must not leak), findings sorted by
	// (operation, field path, kind), identities sorted, and
	// schema-less operations sorted.
	noSchema := func() map[string]any {
		return map[string]any{
			"get": map[string]any{
				"responses": map[string]any{
					"200": map[string]any{"description": "no content declared"},
				},
			},
		}
	}
	detSpec := spec()
	paths := detSpec["paths"].(map[string]any)
	paths["/api/zeta"] = noSchema()
	paths["/api/alpha"] = noSchema()

	exchanges := []models.Exchange{
		exchange("carol", "GET", "http://127.0.0.1:8888/api/zeta", 200, `{"otp": "canary"}`),
		exchange("bob", "GET", "http://127.0.0.1:8888/identity/api/v2/user/dashboard", 200,
			`{"id": 2, "role": "user", "password": "canary"}`),
		exchange("alice", "GET", "http://127.0.0.1:8888/api/alpha", 200, `{"otp": "canary"}`),
		exchange("alice", "GET", "http://127.0.0.1:8888/identity/api/v2/user/dashboard", 200,
			`{"id": 1, "role": "user", "password": "canary"}`),
		exchange("bob", "GET", "http://127.0.0.1:8888/identity/api/v2/user/dashboard", 200,
			`{"id": 2, "role": "user", "password": "canary"}`),
	}
	first := ScanExchanges(exchanges, detSpec)
	for i := 0; i < 30; i++ {
		if got := ScanExchanges(exchanges, detSpec); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs:\n got %+v\nwant %+v", i, got, first)
		}
	}
	if !sort.SliceIsSorted(first.Findings, func(i, j int) bool {
		a, b := first.Findings[i], first.Findings[j]
		if a.Operation != b.Operation {
			return a.Operation < b.Operation
		}
		if a.FieldPath != b.FieldPath {
			return a.FieldPath < b.FieldPath
		}
		return a.Kind < b.Kind
	}) {
		t.Fatalf("findings not sorted: %+v", first.Findings)
	}
	if want := []string{"GET /api/alpha", "GET /api/zeta"}; !reflect.DeepEqual(first.OperationsWithoutSchema, want) {
		t.Fatalf("operations without schema = %v, want %v sorted",
			first.OperationsWithoutSchema, want)
	}
	// (Not hardeningKinds: otp/sensitive_field legitimately
	// appears once per schema-less operation here.)
	var role models.ExposureFinding
	for _, finding := range first.Findings {
		if finding.FieldPath == "role" && finding.Kind == "undeclared_field" {
			role = finding
		}
	}
	if role.Occurrences != 3 || !reflect.DeepEqual(role.Identities, []string{"alice", "bob"}) {
		t.Fatalf("role finding = %+v, want occurrences=3 identities=[alice bob]", role)
	}

	// Reversing the exchange order must not change the
	// finding set, its order, identities or occurrences
	// (only first-seen identity/URL may differ).
	reversed := make([]models.Exchange, len(exchanges))
	for i, ex := range exchanges {
		reversed[len(exchanges)-1-i] = ex
	}
	second := ScanExchanges(reversed, detSpec)
	project := func(report ExposureReport) []string {
		rows := make([]string, 0, len(report.Findings))
		for _, f := range report.Findings {
			declared := "nil"
			if f.Declared != nil {
				declared = fmt.Sprintf("%v", *f.Declared)
			}
			rows = append(rows, strings.Join([]string{
				f.Operation, f.FieldPath, f.Kind, declared,
				strings.Join(f.Identities, ","), fmt.Sprintf("%d", f.Occurrences),
			}, "|"))
		}
		return rows
	}
	if got, want := project(second), project(first); !reflect.DeepEqual(got, want) {
		t.Fatalf("reversed input projection = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(second.OperationsWithoutSchema, first.OperationsWithoutSchema) {
		t.Fatalf("reversed operations without schema = %v, want %v",
			second.OperationsWithoutSchema, first.OperationsWithoutSchema)
	}
}

func TestHardeningNoSecretValuesInReport(t *testing.T) {
	// The core safety guarantee: findings name field paths
	// only. Distinctive canary values — declared sensitive,
	// undeclared sensitive, nested, in arrays, under a
	// sensitive object, and plain undeclared — must appear
	// nowhere in the rendered report.
	canaries := []string{
		"canary-declared-token-value",
		"canary-password-value",
		"canary-nested-ssn-value",
		"canary-array-otp-value",
		"canary-under-password-object",
		"canary-plain-undeclared-value",
		"987654321",
	}
	secretSpec := hardeningSpec("/api/profile", hardeningObjectSchema(map[string]any{
		"id":    map[string]any{"type": "integer"},
		"token": map[string]any{"type": "string"},
		"items": map[string]any{
			"type":  "array",
			"items": hardeningObjectSchema(map[string]any{"id": map[string]any{"type": "integer"}}),
		},
	}))
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/profile", 200, `{
			"id": 1,
			"token": "canary-declared-token-value",
			"password": "canary-password-value",
			"profile": {"ssn": "canary-nested-ssn-value"},
			"items": [{"id": 1, "otp": "canary-array-otp-value"}],
			"secret": {"nested": "canary-under-password-object"},
			"note": "canary-plain-undeclared-value",
			"pin": 987654321
		}`),
	}, secretSpec)
	if len(report.Findings) == 0 {
		t.Fatal("no findings; canary check would be vacuous")
	}
	rendered := fmt.Sprintf("%+v\n%#v", report, report)
	for _, canary := range canaries {
		if strings.Contains(rendered, canary) {
			t.Fatalf("report leaks response value %q:\n%s", canary, rendered)
		}
	}
	// The paths themselves are reported, so the check above
	// is about values, not about missing findings.
	kinds := hardeningKinds(t, report)
	for _, key := range [][2]string{
		{"token", "sensitive_field"},
		{"password", "sensitive_field"},
		{"profile.ssn", "sensitive_field"},
		{"items[*].otp", "sensitive_field"},
		{"secret", "sensitive_field"},
		{"note", "undeclared_field"},
		{"pin", "sensitive_field"},
	} {
		if _, ok := kinds[key]; !ok {
			t.Fatalf("findings = %+v, missing %v", report.Findings, key)
		}
	}
}
