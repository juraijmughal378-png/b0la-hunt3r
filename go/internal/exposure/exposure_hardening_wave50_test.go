package exposure

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonx"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 50 hardening: obfuscated sensitive-name spellings must
// not slip past the token matcher, lookalikes must stay quiet,
// padded identity/method/URL spellings must aggregate into one
// finding (never split, never inject report lines, never leak
// a secret or ID riding in the URL), spec spellings other
// waves already treat as valid must resolve, recursive and
// diamond schemas must terminate, and output must be identical
// under input reordering.

func TestWave50SensitiveNameObfuscations(t *testing.T) {
	for _, name := range []string{
		// Acronym humps: an all-caps prefix followed by a
		// capitalised word is two tokens, not one blob.
		"OTPCode", "SSNNumber", "CVVCode", "IBANNumber",
		"HASHValue", "PINcode", "APIKey",
		// Fullwidth and zero-width/format obfuscation.
		"ｐａｓｓｗｏｒｄ", "ＡＰＩＫｅｙ",
		"pass\u200bword", "pass\ufeffword", "pass\u00adword",
		// Cyrillic homoglyph for the a.
		"p\u0430ssword",
		// Percent-encoding, including double encoding.
		"pass%77ord", "%70assword", "api%5fkey", "pass%2577ord",
		// Split into more than two pieces.
		"pass_wo_rd", "p_a_s_s_w_o_r_d", "pri_vate_key",
		// Digit suffixes and plurals of a sensitive token.
		"password1", "token2", "hash256", "passwords",
		"api_keys", "tokens", "hashes",
	} {
		if !IsSensitiveName(name) {
			t.Fatalf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	// Lookalikes stay quiet under every normalisation above:
	// whole-token matching, never substrings.
	for _, name := range []string{
		"author", "shipping", "tokenizer", "tokenized",
		"secretary", "hashtag", "passage", "passageway",
		"monkey", "keynote", "apiary", "pinboard",
		"saltine", "hashbrown", "ａｕｔｈｏｒ",
		"discount%25", "pass%20age",
	} {
		if IsSensitiveName(name) {
			t.Fatalf("IsSensitiveName(%q) = true, want false", name)
		}
	}
}

func TestWave50PaddingAggregatesAndNothingLeaks(t *testing.T) {
	dashboard := "http://127.0.0.1:8888/identity/api/v2/user/dashboard"
	report := ScanExchanges([]models.Exchange{
		exchange(" alice ", " get ",
			"http://user:canary-userinfo@127.0.0.1:8888/identity/api/v2/user/dashboard?token=canary-query#canary-frag",
			200, `{"id": 1, "role": "canary-role", "password": "canary-password"}`),
		exchange("alice", "GET", dashboard+"\t", 200,
			`{"id": 1, "role": "canary-role", "password": "canary-password"}`),
		// Backslash authority/path spelling of the same URL.
		exchange("alice\n  [sensitive_field] FAKE", "GE\nT",
			`http:\\127.0.0.1:8888\identity\api\v2\user\dashboard`, 200,
			`{"id": 1, "role": "canary-role"}`),
		// A numeric object ID in the path is an ID value and
		// must not ride into the finding URL.
		exchange("alice", "GET", "http://127.0.0.1:3000/api/things/987654321?x=canary-query", 200,
			`{"id": 987654321, "owner": {"email": "a@b.c", "ssn": "canary-ssn"}}`),
	}, spec())

	rendered := fmt.Sprintf("%+v\n%#v", report, report)
	for _, canary := range []string{
		"canary-userinfo", "canary-query", "canary-frag",
		"canary-role", "canary-password", "canary-ssn", "987654321",
	} {
		if strings.Contains(rendered, canary) {
			t.Fatalf("report leaks %q:\n%s", canary, rendered)
		}
	}
	for _, finding := range report.Findings {
		for _, field := range []string{
			finding.IdentityLabel, finding.Method, finding.URL,
			finding.Operation, finding.FieldPath,
			strings.Join(finding.Identities, ","),
		} {
			if strings.ContainsAny(field, "\n\r") {
				t.Fatalf("finding field injects a report line: %q in %+v", field, finding)
			}
		}
	}
	// All three dashboard spellings are one operation and
	// the padded identity is the same identity: one role
	// finding, three occurrences, identities aggregated.
	var role *models.ExposureFinding
	for i := range report.Findings {
		if report.Findings[i].Operation == "unknown" {
			t.Fatalf("padded/backslash spelling split into unknown operation: %+v", report.Findings)
		}
		if report.Findings[i].FieldPath == "role" {
			role = &report.Findings[i]
		}
	}
	if role == nil {
		t.Fatalf("findings = %+v, missing role", report.Findings)
	}
	if role.Operation != "GET /identity/api/v2/user/dashboard" || role.Method != "GET" {
		t.Fatalf("role finding = %+v, want normalised GET dashboard", role)
	}
	if role.Occurrences != 3 {
		t.Fatalf("role occurrences = %d, want 3", role.Occurrences)
	}
	if want := []string{"alice", "alice [sensitive_field] FAKE"}; !reflect.DeepEqual(role.Identities, want) {
		t.Fatalf("role identities = %v, want %v", role.Identities, want)
	}

	// A control character inside a JSON key folds the
	// field path to {redacted} (models contract,
	// 2026-12-22): never a raw line break, and the text
	// after the control character never reaches output.
	report = ScanExchanges([]models.Exchange{
		defaultExchange("{\"id\": 1, \"role\\nFAKE\": 1}"),
	}, spec())
	if len(report.Findings) != 1 || strings.ContainsAny(report.Findings[0].FieldPath, "\n\r") {
		t.Fatalf("findings = %+v, want one finding with a folded field path", report.Findings)
	}
	if report.Findings[0].FieldPath != "{redacted}" ||
		strings.Contains(report.Findings[0].FieldPath, "FAKE") {
		t.Fatalf("field path = %q, want {redacted} with no attacker text", report.Findings[0].FieldPath)
	}

	// Occurrences count exchanges, not array elements: one
	// exchange whose array repeats the field is one
	// occurrence.
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/users", 200,
			`[{"password": "x"}, {"password": "y"}, {"password": "z"}]`),
	}, nil)
	if len(report.Findings) != 1 || report.Findings[0].Occurrences != 1 {
		t.Fatalf("findings = %+v, want one finding with occurrences=1", report.Findings)
	}
}

func TestWave50ResponseSchemaSpellings(t *testing.T) {
	spellSpec := map[string]any{
		"paths": map[string]any{
			"/api/items": map[string]any{
				"GET": map[string]any{
					"responses": map[string]any{
						" 201 ": map[string]any{
							"content": map[string]any{
								"application/vnd.api+json": map[string]any{
									"schema": map[string]any{"title": "vendor"},
								},
								"Application/JSON; charset=utf-8": map[string]any{
									"schema": map[string]any{"title": "exact"},
								},
							},
						},
						"2XX": map[string]any{
							"content": map[string]any{
								"application/vnd.api+json;charset=utf-8": map[string]any{
									"schema": map[string]any{"title": "fallback"},
								},
							},
						},
						"Default": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": map[string]any{"title": "default"},
								},
							},
						},
					},
				},
			},
		},
	}
	op := models.Operation{Method: " get ", Path: "/api/items"}
	// Exact status (padded key, uppercase spec method),
	// application/json preferred over a vendor +json type,
	// deterministically across map iteration orders.
	for i := 0; i < 20; i++ {
		if got := ResponseSchema(spellSpec, op, 201); got["title"] != "exact" {
			t.Fatalf("201 schema = %v, want exact", got)
		}
		if got := ResponseSchema(spellSpec, op, 200); got["title"] != "fallback" {
			t.Fatalf("200 schema = %v, want the 2XX vendor fallback", got)
		}
	}

	// End to end: a 2XX vendor-JSON schema still declares
	// fields, so an extra field is undeclared rather than
	// the operation counting as schema-less.
	scanSpec := map[string]any{
		"paths": map[string]any{
			"/api/items": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"2XX": map[string]any{
							"content": map[string]any{
								"application/vnd.api+json": map[string]any{
									"schema": hardeningObjectSchema(map[string]any{
										"id": map[string]any{"type": "integer"},
									}),
								},
							},
						},
					},
				},
			},
		},
	}
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/items", 200,
			`{"id": 1, "role": "admin"}`),
	}, scanSpec)
	kinds := hardeningKinds(t, report)
	if _, ok := kinds[[2]string{"role", "undeclared_field"}]; !ok {
		t.Fatalf("findings = %+v, want role undeclared_field", report.Findings)
	}
	if len(report.OperationsWithoutSchema) != 0 {
		t.Fatalf("operations without schema = %v, want none", report.OperationsWithoutSchema)
	}

	// A wildcard media range still declares its schema.
	wildSpec := map[string]any{
		"paths": map[string]any{
			"/api/items": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"*/*": map[string]any{
									"schema": map[string]any{"title": "wild"},
								},
							},
						},
					},
				},
			},
		},
	}
	if got := ResponseSchema(wildSpec, models.Operation{Method: "GET", Path: "/api/items"}, 200); got["title"] != "wild" {
		t.Fatalf("wildcard media schema = %v, want wild", got)
	}
}

func TestWave50RecursiveDiamondAndAdditionalProperties(t *testing.T) {
	// A self-referential component schema (friend/manager
	// trees are ordinary API shapes) must terminate with a
	// bounded expansion instead of recursing forever.
	components := map[string]any{
		"User": hardeningObjectSchema(map[string]any{
			"id":      map[string]any{"type": "integer"},
			"friend":  map[string]any{"$ref": "#/components/schemas/User"},
			"manager": map[string]any{"$ref": "#/components/schemas/User"},
		}),
	}
	pairs := DeclaredFieldPairs(
		map[string]any{"$ref": "#/components/schemas/User"}, components)
	for _, want := range []FieldPair{
		{"", "id"}, {"friend", "id"}, {"manager", "id"},
		{"friend.friend", "id"},
	} {
		if !pairs[want] {
			t.Fatalf("recursive pairs missing %v (got %d pairs)", want, len(pairs))
		}
	}
	if len(pairs) > 200 {
		t.Fatalf("recursive expansion produced %d pairs, want bounded", len(pairs))
	}

	// A diamond of allOf $refs (each level naming the next
	// twice) must not blow up exponentially.
	diamond := map[string]any{}
	for i := 30; i >= 0; i-- {
		next := fmt.Sprintf("#/components/schemas/D%d", i+1)
		diamond[fmt.Sprintf("D%d", i)] = map[string]any{
			"allOf": []any{
				map[string]any{"$ref": next},
				map[string]any{"$ref": next},
			},
		}
	}
	diamond["D31"] = hardeningObjectSchema(map[string]any{
		"id": map[string]any{"type": "integer"},
	})
	pairs = DeclaredFieldPairs(
		map[string]any{"$ref": "#/components/schemas/D0"}, diamond)
	if !pairs[FieldPair{"", "id"}] {
		t.Fatalf("diamond pairs = %v, missing id", pairs)
	}

	// additionalProperties: true explicitly declares extra
	// fields, so they are not undeclared (a sensitive one
	// is still sensitive, marked declared).
	openSpec := hardeningSpec("/api/open", map[string]any{
		"type":                 "object",
		"properties":           map[string]any{"id": map[string]any{"type": "integer"}},
		"additionalProperties": true,
	})
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/open", 200,
			`{"id": 1, "anything": 1, "nested": {"deep": 1}, "password": "canary"}`),
	}, openSpec)
	kinds := hardeningKinds(t, report)
	if len(kinds) != 1 {
		t.Fatalf("findings = %+v, want only password sensitive_field", report.Findings)
	}
	if f := kinds[[2]string{"password", "sensitive_field"}]; f.Declared == nil || !*f.Declared {
		t.Fatalf("password finding = %+v, want declared=true under additionalProperties", f)
	}

	// additionalProperties as a schema declares arbitrary
	// keys whose values follow that schema.
	mapSpec := hardeningSpec("/api/maps", map[string]any{
		"type":       "object",
		"properties": map[string]any{"id": map[string]any{"type": "integer"}},
		"additionalProperties": hardeningObjectSchema(map[string]any{
			"email": map[string]any{"type": "string"},
		}),
	})
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/maps", 200,
			`{"id": 1, "meta": {"email": "a@b.c", "ssn": "canary"}}`),
	}, mapSpec)
	kinds = hardeningKinds(t, report)
	if len(kinds) != 2 {
		t.Fatalf("findings = %+v, want only meta.ssn undeclared+sensitive", report.Findings)
	}
	for _, kind := range []string{"undeclared_field", "sensitive_field"} {
		if _, ok := kinds[[2]string{"meta.ssn", kind}]; !ok {
			t.Fatalf("findings = %+v, missing meta.ssn %s", report.Findings, kind)
		}
	}

	// A boolean-true property schema and an array schema
	// with no items constraint declare their contents
	// unconstrained.
	freeSpec := hardeningSpec("/api/free", hardeningObjectSchema(map[string]any{
		"meta":  true,
		"items": map[string]any{"type": "array"},
	}))
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/free", 200,
			`{"meta": {"anything": 1}, "items": [{"whatever": 1}]}`),
	}, freeSpec)
	if len(report.Findings) != 0 {
		t.Fatalf("findings = %+v, want none under unconstrained schemas", report.Findings)
	}

	// additionalProperties: false keeps the strict reading.
	closedSpec := hardeningSpec("/api/closed", map[string]any{
		"type":                 "object",
		"properties":           map[string]any{"id": map[string]any{"type": "integer"}},
		"additionalProperties": false,
	})
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/closed", 200,
			`{"id": 1, "role": "admin"}`),
	}, closedSpec)
	if _, ok := hardeningKinds(t, report)[[2]string{"role", "undeclared_field"}]; !ok {
		t.Fatalf("findings = %+v, want role undeclared_field", report.Findings)
	}
}

func TestWave50DeterminismMergeAndHugeInputs(t *testing.T) {
	// The same field declared by the 200 schema but not the
	// 201 schema merges to one finding whose declared flag
	// is the alarming value, and the whole report —
	// representative identity/method/URL included — is
	// identical under input reordering.
	mergeSpec := map[string]any{
		"paths": map[string]any{
			"/api/session": map[string]any{
				"get": map[string]any{
					"responses": map[string]any{
						"200": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": hardeningObjectSchema(map[string]any{
										"token": map[string]any{"type": "string"},
									}),
								},
							},
						},
						"201": map[string]any{
							"content": map[string]any{
								"application/json": map[string]any{
									"schema": hardeningObjectSchema(map[string]any{
										"id": map[string]any{"type": "integer"},
									}),
								},
							},
						},
					},
				},
			},
		},
	}
	exchanges := []models.Exchange{
		exchange("bob", "GET", "http://127.0.0.1:8888/api/session?b=2", 200, `{"token": "canary"}`),
		exchange("alice", "GET", "http://127.0.0.1:8888/api/session?a=1", 201, `{"id": 1, "token": "canary"}`),
	}
	forward := ScanExchanges(exchanges, mergeSpec)
	reversed := ScanExchanges([]models.Exchange{exchanges[1], exchanges[0]}, mergeSpec)
	if !reflect.DeepEqual(forward, reversed) {
		t.Fatalf("reordered report differs:\nforward  %+v\nreversed %+v", forward, reversed)
	}
	// One merged sensitive_field finding, plus the
	// undeclared_field finding from the 201 schema.
	if len(forward.Findings) != 2 {
		t.Fatalf("findings = %+v, want sensitive + undeclared token findings", forward.Findings)
	}
	var finding models.ExposureFinding
	for _, f := range forward.Findings {
		if f.Kind == "sensitive_field" {
			finding = f
		}
	}
	if finding.Declared == nil || *finding.Declared {
		t.Fatalf("declared = %v, want false (undeclared in one status schema)", finding.Declared)
	}
	if finding.Occurrences != 2 || finding.IdentityLabel != "alice" {
		t.Fatalf("finding = %+v, want occurrences=2 representative alice", finding)
	}

	// A schema nested far past any real API depth and a
	// cyclic response object both terminate bounded.
	deep := hardeningObjectSchema(map[string]any{"id": map[string]any{"type": "integer"}})
	for i := 0; i < 500; i++ {
		deep = hardeningObjectSchema(map[string]any{"child": deep})
	}
	if pairs := DeclaredFieldPairs(deep, nil); len(pairs) == 0 || len(pairs) > 1000 {
		t.Fatalf("deep schema pairs = %d, want bounded non-empty", len(pairs))
	}
	cyclic := &jsonx.Object{
		Keys:   []string{"a", "password"},
		Values: map[string]any{"password": "canary"},
	}
	cyclic.Values["a"] = cyclic
	if pairs := ResponseFieldPairs(cyclic); len(pairs) == 0 || len(pairs) > 10000 {
		t.Fatalf("cyclic response pairs = %d, want bounded non-empty", len(pairs))
	}
	// A huge field name is linear work, not a hang, and a
	// huge array still counts one occurrence per exchange.
	huge := strings.Repeat("x", 1<<20)
	if IsSensitiveName(huge) {
		t.Fatal("huge benign name reported sensitive")
	}
	var body strings.Builder
	body.WriteString("[")
	for i := 0; i < 5000; i++ {
		if i > 0 {
			body.WriteString(",")
		}
		body.WriteString(`{"password": "canary"}`)
	}
	body.WriteString("]")
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/users", 200, body.String()),
	}, nil)
	if len(report.Findings) != 1 || report.Findings[0].Occurrences != 1 {
		t.Fatalf("findings = %+v, want one finding occurrences=1", report.Findings)
	}
	if strings.Contains(fmt.Sprintf("%+v", report), "canary") {
		t.Fatal("report leaks the canary value")
	}
}
