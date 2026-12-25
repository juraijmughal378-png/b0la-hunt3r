package models

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Lane T 2026-12-25: adversarial rendering of every
// models type carrying auth/session/secret material.
// Lane O found Identity/SessionValue values could reach
// logs/serialisers raw; this pins %v/%+v/%#v, JSON, YAML,
// slog, map-key and nested renderings, plus short
// credential-shaped URL path segments.

const laneTSecret = "lane-t-fixture-secret-9f27"

func laneTRenderings(t *testing.T, v any) []string {
	t.Helper()
	rawJSON, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json marshal %T: %v", v, err)
	}
	rawYAML, err := yaml.Marshal(v)
	if err != nil {
		t.Fatalf("yaml marshal %T: %v", v, err)
	}
	var textBuf, jsonBuf bytes.Buffer
	slog.New(slog.NewTextHandler(&textBuf, nil)).Info("probe", "v", v)
	slog.New(slog.NewJSONHandler(&jsonBuf, nil)).Info("probe", "v", v)
	return []string{
		fmt.Sprintf("%v", v),
		fmt.Sprintf("%+v", v),
		fmt.Sprintf("%#v", v),
		fmt.Sprintf("%s", v),
		string(rawJSON),
		string(rawYAML),
		textBuf.String(),
		jsonBuf.String(),
	}
}

func laneTAssertNoSecret(t *testing.T, what string, renderings []string) {
	t.Helper()
	for _, out := range renderings {
		if strings.Contains(out, laneTSecret) {
			t.Errorf("%s rendering leaked secret: %s", what, out)
		}
	}
}

func TestLaneTIdentityRenderingsRedacted20261225(t *testing.T) {
	id := Identity{
		Label: "alice",
		Role:  RoleAdmin,
		AuthHeaders: map[string]string{
			"Authorization": "Bearer " + laneTSecret,
		},
		Cookies: map[string]string{"session": laneTSecret},
	}
	laneTAssertNoSecret(t, "Identity", laneTRenderings(t, id))
	laneTAssertNoSecret(t, "*Identity", laneTRenderings(t, &id))
	laneTAssertNoSecret(t, "nested Identity", laneTRenderings(t,
		map[string]any{"ids": []Identity{id}}))
	// A label/role smuggling the credential itself must
	// not re-export it through the kept fields.
	smuggled := Identity{
		Label:       laneTSecret,
		Role:        laneTSecret,
		AuthHeaders: map[string]string{"Authorization": laneTSecret},
	}
	laneTAssertNoSecret(t, "smuggled Identity", laneTRenderings(t, smuggled))
	// Label and role survive for legitimate display.
	if out := id.String(); !strings.Contains(out, "alice") ||
		!strings.Contains(out, "admin") {
		t.Errorf("Identity String lost label/role: %s", out)
	}
	// YAML form stays usable and redacted.
	rawYAML, err := yaml.Marshal(id)
	if err != nil {
		t.Fatalf("yaml marshal identity: %v", err)
	}
	if !strings.Contains(string(rawYAML), "alice") {
		t.Errorf("Identity YAML lost label: %s", rawYAML)
	}
}

func TestLaneTSessionValueRenderingsRedacted20261225(t *testing.T) {
	sv := SessionValue{
		Name:           "csrf_token",
		Value:          laneTSecret,
		SourceEndpoint: "GET https://lab.example/form?token=" + laneTSecret,
	}
	laneTAssertNoSecret(t, "SessionValue", laneTRenderings(t, sv))
	laneTAssertNoSecret(t, "*SessionValue", laneTRenderings(t, &sv))
	laneTAssertNoSecret(t, "nested SessionValue", laneTRenderings(t,
		[]SessionValue{sv}))
	smuggled := SessionValue{
		Name:           laneTSecret,
		Value:          laneTSecret,
		SourceEndpoint: "GET https://lab.example/" + laneTSecret,
	}
	laneTAssertNoSecret(t, "smuggled SessionValue",
		laneTRenderings(t, smuggled))
	if out := fmt.Sprintf("%v", sv); !strings.Contains(out, "csrf_token") {
		t.Errorf("SessionValue String lost field name: %s", out)
	}
	// Map-key (MarshalText) form is redacted too.
	keyed, err := json.Marshal(map[SessionValue]int{sv: 1})
	if err != nil {
		t.Fatalf("marshal session value map key: %v", err)
	}
	laneTAssertNoSecret(t, "SessionValue map key", []string{string(keyed)})
}

func TestLaneTExchangeAndHeaderRenderingsRedacted20261225(t *testing.T) {
	ex := Exchange{
		IdentityLabel: "alice",
		Method:        "POST",
		URL:           "https://user:" + laneTSecret + "@lab.example/login?token=" + laneTSecret,
		Status:        200,
		RequestBody:   `{"password":"` + laneTSecret + `"}`,
		ResponseBody:  `{"session":"` + laneTSecret + `"}`,
		RequestHeaders: []HeaderRecord{
			{Name: "authorization", Present: true, Value: "Bearer " + laneTSecret},
			{Name: "content-type", Present: true, Value: "application/json"},
		},
	}
	laneTAssertNoSecret(t, "Exchange", laneTRenderings(t, ex))
	laneTAssertNoSecret(t, "*Exchange", laneTRenderings(t, &ex))
	laneTAssertNoSecret(t, "HeaderRecord",
		laneTRenderings(t, ex.RequestHeaders[0]))
	// Non-secret header values stay readable.
	if out := fmt.Sprintf("%v", ex.RequestHeaders[1]); !strings.Contains(out, "application/json") {
		t.Errorf("HeaderRecord String lost allowlisted value: %s", out)
	}
	if out := fmt.Sprintf("%v", ex); !strings.Contains(out, "POST") ||
		!strings.Contains(out, "lab.example") {
		t.Errorf("Exchange String lost method/host: %s", out)
	}
}

func TestLaneTOwnedAndFindingYAMLRedacted20261225(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	owned := OwnedObject{ObjectID: "1043", OwnerLabel: "alice",
		SourceEndpoint: "GET /api/documents/1043", CanaryMarker: marker}
	finding := Finding{Title: "BOLA", OwnerLabel: "alice",
		AccessedAs: "bob", Endpoint: "GET /api/documents/1043",
		CanaryMarker: marker, Reproductions: 1}
	for _, v := range []any{owned, finding} {
		for _, out := range laneTRenderings(t, v) {
			if strings.Contains(out, marker) {
				t.Errorf("%T rendering leaked marker: %s", v, out)
			}
		}
	}
}

func TestLaneTURLShortCredentialSegments20261225(t *testing.T) {
	for _, raw := range []string{
		"https://lab.example/alice:hunter2/form",
		"https://lab.example/alice%3Ahunter2/form",
		"https://lab.example/reset/password=hunter2",
		"https://lab.example/reset/token=abc123",
		"https://lab.example/users;jsessionid=abc123/profile",
		"https://lab.example/cb/api_key=abc123",
	} {
		got := RedactURL(raw)
		for _, leak := range []string{"hunter2", "abc123"} {
			if strings.Contains(got, leak) {
				t.Errorf("RedactURL(%q) = %q, leaked %q", raw, got, leak)
			}
		}
	}
	// Ordinary glued route structure stays verbatim.
	for _, segment := range []string{
		"fish&chips", "page=2", "sort=created_at",
		"lang=en-US", "date=2026-01-01", ":id", "{id}",
	} {
		if got := FoldPathSegment(segment); got != segment {
			t.Errorf("FoldPathSegment(%q) = %q, want unchanged", segment, got)
		}
	}
}
