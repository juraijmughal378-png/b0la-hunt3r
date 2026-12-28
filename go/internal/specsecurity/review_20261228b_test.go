package specsecurity

// Review 2026-12-28 (wave AF, second pass): oauth2 scheme
// validity. A Swagger 2.0 oauth2 definition carries
// flow + authorizationUrl/tokenUrl, never the OpenAPI 3
// `flows` map, so requiring `flows` flagged every valid
// Swagger oauth2 scheme dangling. Conversely an OpenAPI 3
// `flows` map naming no real flow ({"bogus": {}}), or a
// flow whose value is not a flow object, counted as
// defined, so an operation read secured by a scheme that
// cannot be applied and the dangling reference was missed.

import (
	"reflect"
	"testing"
)

func TestReview20261228bOAuth2SchemeShapes(t *testing.T) {
	// Valid Swagger 2.0 oauth2 definitions (in
	// securityDefinitions, where they live) are defined.
	for name, def := range map[string]map[string]any{
		"implicit": {
			"type": "oauth2", "flow": "implicit",
			"authorizationUrl": "https://lab.test/oauth/authorize",
			"scopes":           map[string]any{"read": "read things"},
		},
		"accessCode": {
			"type": "oauth2", "flow": "accessCode",
			"authorizationUrl": "https://lab.test/oauth/authorize",
			"tokenUrl":         "https://lab.test/oauth/token",
		},
		"password": {
			"type": "oauth2", "flow": "password",
			"tokenUrl": "https://lab.test/oauth/token",
		},
		"application": {
			"type": "oauth2", "flow": "application",
			"tokenUrl": "https://lab.test/oauth/token",
		},
	} {
		spec := map[string]any{
			"swagger":             "2.0",
			"securityDefinitions": map[string]any{"auth": def},
			"paths": map[string]any{"/x": map[string]any{"get": map[string]any{
				"security": []any{map[string]any{"auth": []any{}}},
			}}},
		}
		if got := DanglingSchemeReferences(spec); len(got) != 0 {
			t.Errorf("swagger %s: dangling=%v, want none", name, got)
		}
	}
	// OpenAPI 3 flows naming no real flow, or a non-object
	// flow value, define nothing: the reference dangles.
	for name, def := range map[string]any{
		"bogus flow":     map[string]any{"type": "oauth2", "flows": map[string]any{"bogus": map[string]any{}}},
		"extension only": map[string]any{"type": "oauth2", "flows": map[string]any{"x-custom": map[string]any{}}},
		"flow not map":   map[string]any{"type": "oauth2", "flows": map[string]any{"implicit": "https://lab.test/oauth"}},
		"flow null":      map[string]any{"type": "oauth2", "flows": map[string]any{"implicit": nil}},
		"swagger no url": map[string]any{"type": "oauth2", "flow": "implicit"},
		"swagger bogus":  map[string]any{"type": "oauth2", "flow": "bogus", "tokenUrl": "https://lab.test/oauth/token"},
	} {
		if got := DanglingSchemeReferences(laneLSpecWithDef(def)); !reflect.DeepEqual(got, []string{"auth"}) {
			t.Errorf("%s: dangling=%v, want [auth]", name, got)
		}
	}
	// Positive controls: real OpenAPI 3 flows stay defined,
	// including alongside an extension entry.
	for name, def := range map[string]any{
		"implicit":        map[string]any{"type": "oauth2", "flows": map[string]any{"implicit": map[string]any{}}},
		"clientCreds+ext": map[string]any{"type": "oauth2", "flows": map[string]any{"clientCredentials": map[string]any{}, "x-note": "hi"}},
	} {
		if got := DanglingSchemeReferences(laneLSpecWithDef(def)); len(got) != 0 {
			t.Errorf("%s: dangling=%v, want none", name, got)
		}
	}
}
