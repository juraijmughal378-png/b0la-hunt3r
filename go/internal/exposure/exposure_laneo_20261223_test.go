package exposure

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-23 Lane O adversarial review: BOPLA read side —
// path ambiguity, drift-vs-leak distinction, sensitive-name
// matching and field-path/label redaction.

func laneoFinding(report ExposureReport, path, kind string) *models.ExposureFinding {
	for i := range report.Findings {
		if report.Findings[i].FieldPath == path && report.Findings[i].Kind == kind {
			return &report.Findings[i]
		}
	}
	return nil
}

// A dotted key and nested objects used to share one path
// spelling, so a declared "a.b" object hid the nested
// a.b.name from the undeclared check (and vice versa), a
// literal "a[*]" key matched an array declaration, and a
// property literally named "*" acted as the
// additionalProperties wildcard declaring everything.
func TestLaneOPathAmbiguityCannotHideUndeclared(t *testing.T) {
	url := "http://127.0.0.1:8888/api/things"

	// Declared dotted key, nested response: name is NOT
	// declared by the dotted property.
	schema := hardeningObjectSchema(map[string]any{
		"a.b": hardeningObjectSchema(map[string]any{"name": map[string]any{"type": "string"}}),
	})
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", url, 200, `{"a":{"b":{"name":"x"}}}`),
	}, hardeningSpec("/api/things", schema))
	if laneoFinding(report, "a.b.name", "undeclared_field") == nil {
		t.Fatalf("nested name hidden by dotted declaration: %+v", report.Findings)
	}

	// Declared nesting, dotted response key: the dotted
	// key's children are not the nested declaration, and
	// the display path escapes the literal dot.
	schema = hardeningObjectSchema(map[string]any{
		"a": hardeningObjectSchema(map[string]any{
			"b": hardeningObjectSchema(map[string]any{"name": map[string]any{"type": "string"}}),
		}),
	})
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", url, 200, `{"a.b":{"name":"x","password":"y"}}`),
	}, hardeningSpec("/api/things", schema))
	// Display escapes the dot; escapeControls then doubles
	// the backslash, so the stored path is a\\.b.password.
	f := laneoFinding(report, `a\\.b.password`, "undeclared_field")
	if f == nil {
		t.Fatalf("dotted-key password not undeclared under escaped path: %+v", report.Findings)
	}
	if s := laneoFinding(report, `a\\.b.password`, "sensitive_field"); s == nil ||
		s.Declared == nil || *s.Declared {
		t.Fatalf("dotted-key password sensitive finding = %+v, want declared=false", s)
	}

	// Literal "a[*]" key vs declared array of objects.
	schema = hardeningObjectSchema(map[string]any{
		"a": map[string]any{"type": "array", "items": hardeningObjectSchema(
			map[string]any{"name": map[string]any{"type": "string"}})},
	})
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", url, 200, `{"a[*]":{"name":"x"}}`),
	}, hardeningSpec("/api/things", schema))
	found := false
	for _, finding := range report.Findings {
		if finding.Kind == "undeclared_field" && strings.HasSuffix(finding.FieldPath, "name") {
			found = true
		}
	}
	if !found {
		t.Fatalf("bracket-key name hidden by array declaration: %+v", report.Findings)
	}

	// A property literally named "*" declares only itself.
	schema = hardeningObjectSchema(map[string]any{"*": map[string]any{"type": "string"}})
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", url, 200, `{"*":"x","role":"y","password":"z"}`),
	}, hardeningSpec("/api/things", schema))
	if laneoFinding(report, "role", "undeclared_field") == nil {
		t.Fatalf("literal * property declared role: %+v", report.Findings)
	}
	if s := laneoFinding(report, "password", "sensitive_field"); s == nil ||
		s.Declared == nil || *s.Declared {
		t.Fatalf("password under literal * = %+v, want declared=false", s)
	}
	for _, finding := range report.Findings {
		if finding.FieldPath == `\*` || finding.FieldPath == `\\*` {
			t.Fatalf("literal * field itself flagged: %+v", finding)
		}
	}
}

// patternProperties and $ref sibling keywords declare
// fields: flagging them as undeclared drift is a false
// positive that drowns real leaks. A non-matching key and
// a forbidden (false) pattern still flag.
func TestLaneOPatternPropertiesAndRefSiblingsDeclared(t *testing.T) {
	url := "http://127.0.0.1:8888/api/things"
	schema := map[string]any{
		"type":       "object",
		"properties": map[string]any{"id": map[string]any{"type": "integer"}},
		"patternProperties": map[string]any{
			"^x-":        hardeningObjectSchema(map[string]any{"trace": map[string]any{"type": "string"}}),
			"^internal-": false,
		},
	}
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", url, 200,
			`{"id":1,"x-meta":{"trace":"abc","password":"y"},"y-meta":{"trace":"abc"},"internal-note":"z"}`),
	}, hardeningSpec("/api/things", schema))
	if laneoFinding(report, "x-meta", "undeclared_field") != nil ||
		laneoFinding(report, "x-meta.trace", "undeclared_field") != nil {
		t.Fatalf("pattern-declared fields flagged: %+v", report.Findings)
	}
	// Subfields are declared only under pattern-matching
	// keys, and a sensitive subfield under a pattern is
	// sensitive but declared.
	if s := laneoFinding(report, "x-meta.password", "sensitive_field"); s == nil ||
		s.Declared == nil || !*s.Declared {
		// password is not in the pattern sub-schema, so
		// declared must be false; either way it must exist.
		if s == nil {
			t.Fatalf("x-meta.password sensitive finding missing: %+v", report.Findings)
		}
		if *s.Declared {
			t.Fatalf("x-meta.password declared=true, pattern schema does not declare it")
		}
	}
	if laneoFinding(report, "y-meta", "undeclared_field") == nil ||
		laneoFinding(report, "y-meta.trace", "undeclared_field") == nil {
		t.Fatalf("non-matching key not flagged: %+v", report.Findings)
	}
	if laneoFinding(report, "internal-note", "undeclared_field") == nil {
		t.Fatalf("false-pattern field not flagged: %+v", report.Findings)
	}

	// Array-valued pattern property: element fields are
	// declared under the pattern sub-schema's items.
	schema = map[string]any{
		"type": "object",
		"patternProperties": map[string]any{
			"^x-": map[string]any{"type": "array", "items": hardeningObjectSchema(
				map[string]any{"trace": map[string]any{"type": "string"}})},
		},
	}
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", url, 200, `{"x-list":[{"trace":"abc","role":"y"}]}`),
	}, hardeningSpec("/api/things", schema))
	if laneoFinding(report, "x-list[*].trace", "undeclared_field") != nil {
		t.Fatalf("pattern array element field flagged: %+v", report.Findings)
	}
	if laneoFinding(report, "x-list[*].role", "undeclared_field") == nil {
		t.Fatalf("undeclared pattern array element field not flagged: %+v", report.Findings)
	}

	// $ref with sibling properties (OpenAPI 3.1).
	spec := hardeningSpec("/api/things", map[string]any{
		"$ref":       "#/components/schemas/User",
		"properties": map[string]any{"extra": map[string]any{"type": "string"}},
	})
	spec["components"] = map[string]any{"schemas": map[string]any{
		"User": hardeningObjectSchema(map[string]any{"id": map[string]any{"type": "integer"}}),
	}}
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", url, 200, `{"id":1,"extra":"x","role":"y"}`),
	}, spec)
	if laneoFinding(report, "extra", "undeclared_field") != nil ||
		laneoFinding(report, "id", "undeclared_field") != nil {
		t.Fatalf("ref/sibling declared fields flagged: %+v", report.Findings)
	}
	if laneoFinding(report, "role", "undeclared_field") == nil {
		t.Fatalf("undeclared role not flagged beside $ref: %+v", report.Findings)
	}

	// Percent-encoded component name and a deeper pointer.
	spec = hardeningSpec("/api/things", map[string]any{"$ref": "#/components/schemas/My%20User"})
	spec["components"] = map[string]any{"schemas": map[string]any{
		"My User": hardeningObjectSchema(map[string]any{"id": map[string]any{"type": "integer"}}),
	}}
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", url, 200, `{"id":1}`),
	}, spec)
	if len(report.Findings) != 0 {
		t.Fatalf("encoded component ref not resolved: %+v", report.Findings)
	}
}

// Leet/@/$ spellings and capital homoglyphs must not slip
// the sensitive matcher (fieldvis already caught most);
// whole-token lookalikes stay clean.
func TestLaneOSensitiveNameLeetAndHomoglyphs(t *testing.T) {
	for _, name := range []string{
		"passw0rd", "t0ken", "p@ssword", "pa$$word", "$ecret",
		"passw0rd1", "t0ken2", "s3cret", "Ѕecret", "Іban",
		"token@host", "password@123", "token$value",
	} {
		if !IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{
		"author", "authorName", "shipping", "shippingAddress",
		"tokenizer", "secretary", "passage", "monkey", "api",
		"key", "session", "access", "hashtag", "discardCount",
	} {
		if IsSensitiveName(name) {
			t.Errorf("IsSensitiveName(%q) = true, want false", name)
		}
	}
}

// A secret glued to an identity/method label or riding in
// the spec operation path must never land in a finding;
// the URL redaction alone used to leave all three printing
// verbatim. Ordinary labels and templates survive, and
// redaction is idempotent across the scan/addFinding path.
func TestLaneOSecretLabelsNeverPrinted(t *testing.T) {
	canary := "canary123456"
	report := ScanExchanges([]models.Exchange{
		exchange("alice sk-live-"+canary, "Bearer sk-live-"+canary,
			"http://127.0.0.1:8888/api/things", 200, `{"password":"x"}`),
	}, nil)
	if len(report.Findings) != 1 {
		t.Fatalf("findings = %+v, want one", report.Findings)
	}
	rendered := fmt.Sprintf("%+v", report)
	if strings.Contains(rendered, canary) {
		t.Fatalf("report leaks label secret: %s", rendered)
	}
	if !strings.HasPrefix(report.Findings[0].IdentityLabel, "{redacted}~") ||
		!strings.HasPrefix(report.Findings[0].Method, "{redacted}~") {
		t.Fatalf("labels not redacted: %+v", report.Findings[0])
	}
	// Idempotent: normalising the redacted label keeps it.
	if got := normalizeIdentity(report.Findings[0].IdentityLabel); got != report.Findings[0].IdentityLabel {
		t.Fatalf("identity redaction not idempotent: %q -> %q", report.Findings[0].IdentityLabel, got)
	}

	schema := hardeningObjectSchema(map[string]any{})
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/sk-live-"+canary+"/things", 200, `{"password":"x"}`),
	}, hardeningSpec("/api/sk-live-"+canary+"/things", schema))
	rendered = fmt.Sprintf("%+v", report)
	if strings.Contains(rendered, canary) {
		t.Fatalf("report leaks operation secret: %s", rendered)
	}

	// Ordinary identity/method/template survive untouched.
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/users/7", 200, `{"password":"x"}`),
	}, hardeningSpec("/api/users/{id}", schema))
	f := report.Findings[0]
	if f.IdentityLabel != "alice" || f.Method != "GET" || f.Operation != "GET /api/users/{id}" {
		t.Fatalf("ordinary labels mangled: %+v", f)
	}
}

// Occurrences count exchanges: two dynamic keys folding to
// one display path in a single exchange, with different
// declared flags, used to count the exchange twice.
func TestLaneOFoldedTwinCountsExchangeOnce(t *testing.T) {
	schema := hardeningObjectSchema(map[string]any{
		"sessions": hardeningObjectSchema(map[string]any{
			"{id}": hardeningObjectSchema(map[string]any{"password": map[string]any{"type": "string"}}),
		}),
	})
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://127.0.0.1:8888/api/things", 200,
			`{"sessions":{"123":{"password":"x"},"{id}":{"password":"y"}}}`),
	}, hardeningSpec("/api/things", schema))
	s := laneoFinding(report, "sessions.{id}.password", "sensitive_field")
	if s == nil {
		t.Fatalf("sensitive finding missing: %+v", report.Findings)
	}
	if s.Occurrences != 1 {
		t.Fatalf("occurrences = %d, want 1 (one exchange)", s.Occurrences)
	}
	// The merged declared flag keeps the alarming value:
	// one twin was undeclared.
	if s.Declared == nil || *s.Declared {
		t.Fatalf("declared = %v, want false (undeclared twin)", s.Declared)
	}
}
