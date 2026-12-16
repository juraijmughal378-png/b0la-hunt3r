package signals

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		ResponseBody:  body,
	}
}

func TestCollectRollsUpLoudFirst(t *testing.T) {
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/admin/users", 200, `[]`),
		ex("alice", "GET", "http://lab/api/profile", 200, `{"id":1,"email":"a@x"}`),
		ex("bob", "GET", "http://lab/api/profile", 200, `{"id":2}`),
	}, nil)
	// The fixture now yields 3 signals: the loud adminpath
	// route first, then the quiet fieldvis difference and
	// the quiet piileak email field on the same profile
	// response (2026-12-11 extra: piileak joined the
	// roll-up). Loud-first ordering is unchanged.
	if len(signals) != 3 {
		t.Fatalf("signals = %+v", signals)
	}
	if !signals[0].Loud || signals[0].Module != "adminpath" {
		t.Fatalf("first signal = %+v", signals[0])
	}
	for _, sig := range signals[1:] {
		if sig.Loud {
			t.Fatalf("quiet signal marked loud: %+v", sig)
		}
	}
}

func TestCollectQuietVerdictsOmitted(t *testing.T) {
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200, `{"id":9,"title":"a"}`),
		ex("bob", "GET", "http://lab/api/documents/10", 200, `{"id":10,"title":"b"}`),
		ex("alice", "GET", "http://lab/api/missing", 404, `{"error":"not found"}`),
	}, nil)
	if len(signals) != 0 {
		t.Fatalf("signals = %+v", signals)
	}
}

func TestCollectWithoutSpecSkipsShadowBulk(t *testing.T) {
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/undocumented", 200, `{"id":1}`),
	}, nil)
	for _, s := range signals {
		if s.Module == "shadow" || s.Module == "bulk" {
			t.Fatalf("spec-side signal without spec: %+v", s)
		}
	}
}

func TestCollectWithSpecIncludesShadow(t *testing.T) {
	spec := map[string]any{
		"openapi": "3.0.0",
		"paths": map[string]any{
			"/api/documents": map[string]any{
				"get": map[string]any{"responses": map[string]any{"200": map[string]any{}}},
			},
		},
	}
	signals := Collect([]models.Exchange{
		ex("alice", "GET", "http://lab/api/undocumented", 200, `{"id":1}`),
	}, spec)
	found := false
	for _, s := range signals {
		if s.Module == "shadow" && s.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("signals = %+v", signals)
	}
}

func TestSummaryCounts(t *testing.T) {
	signals := []Signal{{Loud: true}, {Loud: false}, {Loud: true}}
	if got := Summary(signals); !strings.Contains(got, "3 signal(s), 2 loud") {
		t.Fatalf("summary = %q", got)
	}
}

func TestEmptyInput(t *testing.T) {
	if signals := Collect(nil, nil); len(signals) != 0 {
		t.Fatalf("signals = %+v", signals)
	}
}

func TestCollectIncludesGraphqlLoud(t *testing.T) {
	req := `{"query":"query($id: ID!) { user(id: $id) { id } }","variables":{"id":"42"}}`
	resp := `{"data":{"user":{"id":"42"}}}`
	mk := func(identity string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: "POST",
			URL: "http://127.0.0.1:4000/graphql", Status: 200,
			RequestBody: req, ResponseBody: resp}
	}
	signals := Collect([]models.Exchange{mk("alice"), mk("bob")}, nil)
	found := false
	for _, s := range signals {
		if s.Module == "graphql" && s.Verdict == "cross_id_served" && s.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("graphql cross_id_served loud signal missing: %+v", signals)
	}
}

func TestCollectHeaderHardeningAndCredentialPresence(t *testing.T) {
	strong := []models.HeaderRecord{
		{Name: "x-content-type-options", Present: true, Value: "nosniff"},
		{Name: "x-frame-options", Present: true, Value: "DENY"},
		{Name: "referrer-policy", Present: true, Value: "same-origin"},
		{Name: "permissions-policy", Present: true, Value: "camera=()"},
		{Name: "set-cookie", Present: true, Cookies: []models.CookieFlags{
			{SessionLike: true, SameSite: "lax"},
		}},
	}
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/a",
			RequestHeaders: []models.HeaderRecord{
				{Name: "authorization", Present: true}},
			ResponseHeaders: strong},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://other.example.test/b",
			RequestHeaders: []models.HeaderRecord{
				{Name: "authorization", Present: true}},
			ResponseHeaders: strong},
	}
	byVerdict := map[string]Signal{}
	for _, s := range Collect(exchanges, nil) {
		byVerdict[s.Verdict] = s
	}
	// Loud: credential presence cross-host, session cookie
	// missing Secure/HttpOnly. Non-loud: hsts_missing.
	for verdict, loud := range map[string]bool{
		"credential_header_cross_host":    true,
		"session_cookie_missing_secure":   true,
		"session_cookie_missing_httponly": true,
		"hsts_missing":                    false,
	} {
		s, ok := byVerdict[verdict]
		if !ok || s.Loud != loud {
			t.Errorf("%s = %+v (present %v), want loud=%v", verdict, s, ok, loud)
		}
		if Remediation(s.Module, s.Verdict) == "" {
			t.Errorf("%s has no remediation", verdict)
		}
	}
}

func TestCollectIncludesAPIKeyLeakAndDeserial(t *testing.T) {
	aws := "AKIA" + strings.Repeat("Z", 16)
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/keys",
			RequestBody: `{"api_key":"` + aws + `"}`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://api.example.test/keys/1",
			ResponseBody: `{"api_key":"` + aws + `"}`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/load",
			RequestBody: `{"data":"rO0ABXNyABFqYXZh"}`},
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:         "https://api.example.test/import",
			RequestBody: `<!DOCTYPE root [<!ENTITY x SYSTEM "file:///etc/passwd">]><root>&x;</root>`},
	}
	byModuleVerdict := map[string]Signal{}
	for _, s := range Collect(exchanges, nil) {
		byModuleVerdict[s.Module+"/"+s.Verdict] = s
		if strings.Contains(s.Detail, aws) {
			t.Fatalf("key value leaked in signal detail: %s", s.Detail)
		}
	}
	for _, key := range []string{
		"apikeyleak/cross_identity_key_served",
		"deserial/deserialization_marker_served",
		"xxe/external_entity_served",
	} {
		s, ok := byModuleVerdict[key]
		if !ok || !s.Loud {
			t.Errorf("%s = %+v (present %v), want loud", key, s, ok)
		}
		if Remediation(s.Module, s.Verdict) == "" {
			t.Errorf("%s has no remediation", key)
		}
	}
	// Quiet apikeyleak verdicts stay out of the roll-up.
	for _, key := range []string{
		"apikeyleak/own_key_echo",
		"apikeyleak/key_in_request_body",
	} {
		if _, ok := byModuleVerdict[key]; ok {
			t.Errorf("quiet verdict %s in roll-up", key)
		}
	}
}

func TestCollectIncludesGraphqlGlobalIDSignals(t *testing.T) {
	// Same Relay global ID (User:42) served to both
	// identities via a badly named variable: loud
	// global_id_cross_served in the roll-up.
	req := `{"query":"query($cursor: ID!) { node(id: $cursor) { id } }","variables":{"cursor":"VXNlcjo0Mg=="}}`
	resp := `{"data":{"node":{"id":"VXNlcjo0Mg=="}}}`
	mk := func(identity string) models.Exchange {
		return models.Exchange{IdentityLabel: identity, Method: "POST",
			URL: "http://127.0.0.1:4000/graphql", Status: 200,
			RequestBody: req, ResponseBody: resp}
	}
	signals := Collect([]models.Exchange{mk("alice"), mk("bob")}, nil)
	found := false
	for _, s := range signals {
		if s.Module == "graphql" && s.Verdict == "global_id_cross_served" && s.Loud {
			found = true
			if Remediation(s.Module, s.Verdict) == "" {
				t.Fatalf("global-id signal without remediation: %+v", s)
			}
		}
	}
	if !found {
		t.Fatalf("graphql global_id_cross_served loud signal missing: %+v", signals)
	}
}
