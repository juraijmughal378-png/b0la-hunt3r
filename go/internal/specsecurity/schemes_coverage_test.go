package specsecurity

import (
	"encoding/json"
	"testing"
)

func TestSecuritySchemesShapes(t *testing.T) {
	spec := map[string]any{"components": map[string]any{"securitySchemes": map[string]any{
		"bearer":  map[string]any{"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
		"basic":   map[string]any{"type": "http", "scheme": "basic", "bearerFormat": ""},
		"key":     map[string]any{"type": "apiKey", "in": "header", "name": "X-Key"},
		"oauth":   map[string]any{"type": "oauth2"},
		"broken":  "not-a-map",
		"numeric": map[string]any{"type": json.Number("3")},
		"boolish": map[string]any{"type": true},
	}}}
	got := SecuritySchemes(spec)
	want := map[string]string{
		"bearer": "http/bearer (JWT)", "basic": "http/basic",
		"key": "apiKey header X-Key", "oauth": "oauth2",
		"broken": "undeclared type", "numeric": "3", "boolish": "True",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q want %q", k, got[k], v)
		}
	}
	if len(SecuritySchemes(map[string]any{})) != 0 {
		t.Fatal("empty spec must yield no schemes")
	}
}

func TestTruthyShapes(t *testing.T) {
	for _, v := range []any{nil, false, "", json.Number("0"), []any{}, map[string]any{}} {
		if truthy(v) {
			t.Errorf("truthy(%#v) = true", v)
		}
	}
	for _, v := range []any{true, "x", json.Number("1"), []any{1}, map[string]any{"a": 1}, 42} {
		if !truthy(v) {
			t.Errorf("truthy(%#v) = false", v)
		}
	}
	if pythonStr(nil, "d") != "d" || pythonStr(false, "") != "False" {
		t.Fatal("pythonStr mismatch")
	}
}
