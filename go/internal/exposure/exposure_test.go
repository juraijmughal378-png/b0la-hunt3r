package exposure

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Mirrors tests/test_exposure.py case for case. Everything here
// is offline against synthetic specs and exchanges — no lab, no
// network.

func exchange(label, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: label,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  body,
	}
}

func defaultExchange(body string) models.Exchange {
	return exchange("alice", "GET",
		"http://127.0.0.1:8888/identity/api/v2/user/dashboard", 200, body)
}

func spec() map[string]any {
	return map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			"/identity/api/v2/user/dashboard": map[string]any{
				"get": map[string]any{
					"operationId": "dashboard",
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{"$ref": "#/components/schemas/User"},
								},
							},
						},
					},
				},
			},
			"/api/things/{id}": map[string]any{
				"get": map[string]any{
					"operationId": "getThing",
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{
										"type": "object",
										"properties": map[string]any{
											"id": map[string]any{"type": "integer"},
											"owner": map[string]any{
												"type": "object",
												"properties": map[string]any{
													"email": map[string]any{"type": "string"},
												},
											},
										},
									},
								},
							},
						},
					},
				},
			},
			"/api/noschema": map[string]any{
				"get": map[string]any{
					"operationId": "noSchema",
					"responses": map[string]any{
						"200": map[string]any{"description": "no content declared"},
					},
				},
			},
		},
		"components": map[string]any{
			"schemas": map[string]any{
				"User": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"id":    map[string]any{"type": "integer"},
						"name":  map[string]any{"type": "string"},
						"email": map[string]any{"type": "string"},
					},
				},
			},
		},
	}
}

func TestFieldNameTokens(t *testing.T) {
	cases := map[string][]string{
		"apiKey":      {"api", "key"},
		"card_number": {"card", "number"},
		"pincode":     {"pincode"},
	}
	for name, want := range cases {
		if got := FieldNameTokens(name); !reflect.DeepEqual(got, want) {
			t.Fatalf("tokens(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestSensitiveNameMatching(t *testing.T) {
	for _, name := range []string{"password", "passwd", "api_key", "apiKey", "pincode",
		"secret_token", "password_hash", "otp", "ssn"} {
		if !IsSensitiveName(name) {
			t.Fatalf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	// Lookalikes must stay clean: whole-token matching, not substrings.
	for _, name := range []string{"author", "shipping", "tokenizer", "secretary",
		"pinboard", "hashtag"} {
		if IsSensitiveName(name) {
			t.Fatalf("IsSensitiveName(%q) = true, want false", name)
		}
	}
}

func TestDeclaredPairsFollowRefsAndNesting(t *testing.T) {
	components := spec()["components"].(map[string]any)["schemas"].(map[string]any)
	pairs := DeclaredFieldPairs(
		map[string]any{"$ref": "#/components/schemas/User"}, components)
	want := map[FieldPair]bool{
		{"", "id"}: true, {"", "name"}: true, {"", "email"}: true,
	}
	if !reflect.DeepEqual(pairs, want) {
		t.Fatalf("pairs = %v, want %v", pairs, want)
	}
}

func TestResponsePairsNestAndArray(t *testing.T) {
	body, err := jsonx.Parse([]byte(`{"user": {"id": 1, "tags": ["a"]}, "items": [{"id": 2}]}`))
	if err != nil {
		t.Fatal(err)
	}
	pairs := ResponseFieldPairs(body)
	contains := func(want FieldPair) bool {
		for _, p := range pairs {
			if p == want {
				return true
			}
		}
		return false
	}
	for _, want := range []FieldPair{
		{"", "user"}, {"user", "id"}, {"user", "tags"}, {"items[*]", "id"},
	} {
		if !contains(want) {
			t.Fatalf("pairs = %v, missing %v", pairs, want)
		}
	}
}

func TestDeclaredFieldNotFlagged(t *testing.T) {
	report := ScanExchanges(
		[]models.Exchange{defaultExchange(`{"id": 6, "name": "alice", "email": "a@b.c"}`)},
		spec(),
	)
	if len(report.Findings) != 0 {
		t.Fatalf("findings = %+v, want []", report.Findings)
	}
	if report.Scanned != 1 {
		t.Fatalf("scanned = %d, want 1", report.Scanned)
	}
}

func TestUndeclaredFieldFlaggedWithPath(t *testing.T) {
	report := ScanExchanges(
		[]models.Exchange{defaultExchange(`{"id": 6, "email": "a@b.c", "role": "admin"}`)},
		spec(),
	)
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", report.Findings)
	}
	finding := report.Findings[0]
	if finding.Kind != "undeclared_field" {
		t.Fatalf("kind = %q", finding.Kind)
	}
	if finding.FieldPath != "role" {
		t.Fatalf("field_path = %q, want role", finding.FieldPath)
	}
	if finding.Declared == nil || *finding.Declared != false {
		t.Fatalf("declared = %v, want false", finding.Declared)
	}
	if finding.Operation != "GET /identity/api/v2/user/dashboard" {
		t.Fatalf("operation = %q", finding.Operation)
	}
	// No response value is ever kept in a finding.
	if strings.Contains(fmt.Sprintf("%+v", finding), "admin") {
		t.Fatal("finding contains the response value admin")
	}
}

func TestNestedUndeclaredFieldUsesJSONPath(t *testing.T) {
	report := ScanExchanges(
		[]models.Exchange{exchange("alice", "GET", "http://127.0.0.1:3000/api/things/42", 200,
			`{"id": 42, "owner": {"email": "a@b.c", "ssn": "x"}}`)},
		spec(),
	)
	kinds := map[[2]string]bool{}
	for _, f := range report.Findings {
		kinds[[2]string{f.FieldPath, f.Kind}] = true
	}
	// owner.ssn is undeclared AND sensitive: two findings, one path.
	if !kinds[[2]string{"owner.ssn", "undeclared_field"}] {
		t.Fatalf("kinds = %v, missing owner.ssn undeclared_field", kinds)
	}
	if !kinds[[2]string{"owner.ssn", "sensitive_field"}] {
		t.Fatalf("kinds = %v, missing owner.ssn sensitive_field", kinds)
	}
}

func TestDeclaredSensitiveFieldFlaggedButMarkedDeclared(t *testing.T) {
	spec := map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			"/identity/api/v2/user/dashboard": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{
										"type": "object",
										"properties": map[string]any{
											"token": map[string]any{"type": "string"},
										},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	report := ScanExchanges(
		[]models.Exchange{defaultExchange(`{"token": "abc"}`)}, spec)
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", report.Findings)
	}
	if report.Findings[0].Kind != "sensitive_field" {
		t.Fatalf("kind = %q", report.Findings[0].Kind)
	}
	if report.Findings[0].Declared == nil || *report.Findings[0].Declared != true {
		t.Fatalf("declared = %v, want true", report.Findings[0].Declared)
	}
}

func TestOperationWithoutSchemaOnlySensitiveScan(t *testing.T) {
	report := ScanExchanges(
		[]models.Exchange{exchange("alice", "GET", "http://127.0.0.1:3000/api/noschema", 200,
			`{"id": 1, "pincode": "1234"}`)},
		spec(),
	)
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", report.Findings)
	}
	if report.Findings[0].Kind != "sensitive_field" {
		t.Fatalf("kind = %q", report.Findings[0].Kind)
	}
	if report.Findings[0].Declared != nil {
		t.Fatalf("declared = %v, want nil", report.Findings[0].Declared)
	}
	found := false
	for _, op := range report.OperationsWithoutSchema {
		if op == "GET /api/noschema" {
			found = true
		}
	}
	if !found {
		t.Fatalf("operations_without_schema = %v", report.OperationsWithoutSchema)
	}
}

func TestNon2xxAndNonJSONSkipped(t *testing.T) {
	report := ScanExchanges(
		[]models.Exchange{
			exchange("alice", "GET", "http://127.0.0.1:8888/identity/api/v2/user/dashboard", 404, `{"password": "x"}`),
			defaultExchange("not json at all"),
		},
		spec(),
	)
	if len(report.Findings) != 0 {
		t.Fatalf("findings = %+v, want []", report.Findings)
	}
	if report.SkippedNon2xx != 1 {
		t.Fatalf("skipped_non_2xx = %d, want 1", report.SkippedNon2xx)
	}
	if report.SkippedNonJSON != 1 {
		t.Fatalf("skipped_non_json = %d, want 1", report.SkippedNonJSON)
	}
	if report.Scanned != 0 {
		t.Fatalf("scanned = %d, want 0", report.Scanned)
	}
}

func TestFindingsDeduplicatedAcrossIdentities(t *testing.T) {
	report := ScanExchanges(
		[]models.Exchange{
			exchange("alice", "GET", "http://127.0.0.1:8888/identity/api/v2/user/dashboard", 200, `{"id": 1, "role": "user"}`),
			exchange("bob", "GET", "http://127.0.0.1:8888/identity/api/v2/user/dashboard", 200, `{"id": 2, "role": "user"}`),
		},
		spec(),
	)
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", report.Findings)
	}
	finding := report.Findings[0]
	if !reflect.DeepEqual(finding.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v, want [alice bob]", finding.Identities)
	}
	if finding.Occurrences != 2 {
		t.Fatalf("occurrences = %d, want 2", finding.Occurrences)
	}
}

func TestScanWithoutSpecIsSensitiveOnly(t *testing.T) {
	report := ScanExchanges(
		[]models.Exchange{defaultExchange(`{"id": 1, "password_hash": "abc"}`)},
		nil,
	)
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %+v, want 1", report.Findings)
	}
	if report.Findings[0].Kind != "sensitive_field" {
		t.Fatalf("kind = %q", report.Findings[0].Kind)
	}
	if report.Findings[0].Declared != nil {
		t.Fatalf("declared = %v, want nil", report.Findings[0].Declared)
	}
}
