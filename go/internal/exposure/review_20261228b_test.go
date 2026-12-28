package exposure

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b (wave AD): PII riding in a URL path
// segment in grouped/encoded spellings survived
// redactFindingURL — the SSN shape was only folded for
// dynamic JSON keys (redactFieldComponent), never for URL
// segments, and grouped phone/card/date segments and a
// percent-encoded email matched neither the secret-shape
// nor the ID-shape check, so the finding URL printed the
// PII verbatim. Route words must stay readable.
func TestReview20261228bPIIURLSegmentsFolded(t *testing.T) {
	pii := map[string]string{
		"ssn":             "123-45-6789",
		"ssn encoded":     "123%2D45%2D6789",
		"phone grouped":   "+92-300-1234567",
		"phone encoded":   "%2B92-300-1234567",
		"card grouped":    "4111-1111-1111-1111",
		"date of birth":   "1990-01-15",
		"email encoded":   "alice%40example.test",
		"email plain":     "alice@example.test",
		"iban":            "GB29NWBK60161331926819",
		"phone dotted":    "0300.123.4567",
		"card spaced enc": "4111%201111%201111%201111",
	}
	for name, segment := range pii {
		report := ScanExchanges([]models.Exchange{
			exchange("alice", "GET",
				"http://lab/api/users/"+segment+"/profile", 200,
				`{"password":"hunter2"}`),
		}, nil)
		if len(report.Findings) == 0 {
			t.Fatalf("%s: no findings", name)
		}
		for _, f := range report.Findings {
			if strings.Contains(f.URL, segment) ||
				strings.Contains(f.Operation, segment) {
				t.Errorf("%s: PII segment %q printed in finding %+v",
					name, segment, f)
			}
		}
	}
	// The operation label must not re-print what the URL
	// redaction folded.
	if label := redactOperationLabel("GET /api/users/123-45-6789/profile"); strings.Contains(label, "123-45-6789") {
		t.Errorf("operation label leaked SSN: %q", label)
	}
	// Positive controls: ordinary route words stay readable.
	for _, url := range []string{
		"http://lab/api/users/settings",
		"http://lab/api/order-status/summary",
		"http://lab/api/reports/monthly-summary",
	} {
		report := ScanExchanges([]models.Exchange{
			exchange("alice", "GET", url, 200, `{"password":"hunter2"}`),
		}, nil)
		if len(report.Findings) != 1 ||
			!strings.Contains(report.Findings[0].URL, strings.TrimPrefix(url, "http://lab")) {
			t.Errorf("route words folded: %s -> %+v", url, report.Findings)
		}
	}
}

// Review 2026-12-28b (wave AD): additionalProperties whose
// value schema is an ARRAY of objects declared nothing the
// checker could match — the declared pair path is "*[*]"
// while the response path is "meta[*]", and the wildcard
// substitution replaced the whole segment (array suffix
// included) with "*", so a declared email under an
// arbitrary map key was reported undeclared_field. An
// undeclared sibling must still be caught.
func TestReview20261228bAdditionalPropertiesArray(t *testing.T) {
	arrayOfEmail := map[string]any{
		"type": "array",
		"items": hardeningObjectSchema(map[string]any{
			"email": map[string]any{"type": "string"},
		}),
	}
	spec := hardeningSpec("/api/maps", map[string]any{
		"type":                 "object",
		"properties":           map[string]any{"id": map[string]any{"type": "integer"}},
		"additionalProperties": arrayOfEmail,
	})
	report := ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://lab/api/maps", 200,
			`{"id":1,"meta":[{"email":"a@b.c","ssn":"canary"}]}`),
	}, spec)
	kinds := hardeningKinds(t, report)
	if _, ok := kinds[[2]string{"meta[*].email", "undeclared_field"}]; ok {
		t.Errorf("declared email under additionalProperties array reported undeclared: %+v", report.Findings)
	}
	for _, kind := range []string{"undeclared_field", "sensitive_field"} {
		if _, ok := kinds[[2]string{"meta[*].ssn", kind}]; !ok {
			t.Errorf("missing meta[*].ssn %s: %+v", kind, report.Findings)
		}
	}

	// Nested arrays under the arbitrary key.
	nestedSpec := hardeningSpec("/api/maps", map[string]any{
		"type":       "object",
		"properties": map[string]any{"id": map[string]any{"type": "integer"}},
		"additionalProperties": map[string]any{
			"type":  "array",
			"items": arrayOfEmail,
		},
	})
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://lab/api/maps", 200,
			`{"id":1,"meta":[[{"email":"a@b.c","ssn":"canary"}]]}`),
	}, nestedSpec)
	kinds = hardeningKinds(t, report)
	if _, ok := kinds[[2]string{"meta[*][*].email", "undeclared_field"}]; ok {
		t.Errorf("declared nested-array email reported undeclared: %+v", report.Findings)
	}
	if _, ok := kinds[[2]string{"meta[*][*].ssn", "undeclared_field"}]; !ok {
		t.Errorf("missing meta[*][*].ssn undeclared_field: %+v", report.Findings)
	}

	// additionalProperties:true inside the array items
	// under an arbitrary key declares everything below.
	openSpec := hardeningSpec("/api/maps", map[string]any{
		"type":       "object",
		"properties": map[string]any{"id": map[string]any{"type": "integer"}},
		"additionalProperties": map[string]any{
			"type": "array",
			"items": map[string]any{
				"type":                 "object",
				"additionalProperties": true,
			},
		},
	})
	report = ScanExchanges([]models.Exchange{
		exchange("alice", "GET", "http://lab/api/maps", 200,
			`{"id":1,"meta":[{"anything":{"deep":1}}]}`),
	}, openSpec)
	if len(report.Findings) != 0 {
		t.Errorf("open additionalProperties array items reported findings: %+v", report.Findings)
	}
}
