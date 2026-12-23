package signals

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Loudness regression suite, 2026-12-11 extra session.
// Every verdict arm in Collect's loudness mapping gets a
// minimal fixture that produces it, and the test pins
// loud or quiet. Fixtures are copied from the owning
// module's own tests (same shapes, local helpers here)
// so a future loudness change fails loudly instead of
// silently re-triaging a whole class.
//
// Note the side effect worth knowing: one exchange set
// feeds every module, so a fixture built for one verdict
// may also produce other modules' signals. Tests assert
// on the (module, verdict) pair they target, never on
// the total count.
func lx(identity, method, url string, status int, req, resp string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method, URL: url,
		Status: status, RequestBody: req, ResponseBody: resp}
}

func findSignal(t *testing.T, signals []Signal, module, verdict string) Signal {
	t.Helper()
	for _, s := range signals {
		if s.Module == module && s.Verdict == verdict {
			return s
		}
	}
	t.Fatalf("no (%s, %s) signal in %+v", module, verdict, signals)
	return Signal{}
}

func TestCollectLoudnessActionlevelInconclusive(t *testing.T) {
	s := findSignal(t, Collect([]models.Exchange{
		lx("alice", "GET", "http://lab/api/documents/9", 200, "", ""),
		lx("bob", "PUT", "http://lab/api/documents/9", 400, "", ""),
		lx("bob", "PUT", "http://lab/api/documents/9", 403, "", ""),
	}, nil), "actionlevel", "write_cross_identity_inconclusive")
	if s.Loud {
		t.Fatalf("cross-write inconclusive must be quiet: %+v", s)
	}
}

func TestCollectLoudnessAdminpathInconclusive(t *testing.T) {
	s := findSignal(t, Collect([]models.Exchange{
		lx("bob", "POST", "http://lab/api/internal/invites", 400, "", ""),
	}, nil), "adminpath", "privileged_route_inconclusive")
	if s.Loud {
		t.Fatalf("adminpath inconclusive must be quiet: %+v", s)
	}
}

func TestCollectLoudnessChainleakInconclusive(t *testing.T) {
	s := findSignal(t, Collect([]models.Exchange{
		lx("alice", "GET", "https://api.example.test/v1/orders/123456", 200, "", `{"orderId": 123456}`),
		lx("bob", "GET", "https://api.example.test/v1/orders/123456", 500, `{"orderId": 123456}`, ""),
	}, nil), "chainleak", "chained_disclosure_inconclusive")
	if s.Loud {
		t.Fatalf("chainleak inconclusive must be quiet: %+v", s)
	}
}

func TestCollectLoudnessExistoracleSplits(t *testing.T) {
	signals := Collect([]models.Exchange{
		lx("alice", "GET", "/api/orders/1043", 403, "", `{"error":"forbidden"}`),
		lx("alice", "GET", "/api/orders/1044", 404, "", `{"error":"not_found"}`),
	}, nil)
	s := findSignal(t, signals, "existoracle", "status_split")
	if !s.Loud {
		t.Fatalf("status split must be loud: %+v", s)
	}
	signals = Collect([]models.Exchange{
		lx("alice", "GET", "/api/orders/1043", 403, "", `{"error":"forbidden"}`),
		lx("alice", "GET", "/api/orders/1044", 403, "", `{"error":"not_found"}`),
	}, nil)
	s = findSignal(t, signals, "existoracle", "body_split")
	if !s.Loud {
		t.Fatalf("body split must be loud: %+v", s)
	}
}

func TestCollectLoudnessGrants(t *testing.T) {
	signals := Collect([]models.Exchange{
		lx("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9}`),
		lx("alice", "POST", "/api/documents/123/unfollow", 200, "", `{"ok": true}`),
		lx("alice", "GET", "/api/digest", 200, "", `{"items": [{"document_id": 123, "title": "secret plan"}]}`),
	}, nil)
	s := findSignal(t, signals, "grants", "outlives_revocation")
	if !s.Loud {
		t.Fatalf("grant outliving revocation must be loud: %+v", s)
	}
	signals = Collect([]models.Exchange{
		lx("alice", "POST", "/api/documents/123/follow", 201, "", `{"id": 9, "document_id": 123}`),
	}, nil)
	s = findSignal(t, signals, "grants", "unvalidated")
	if s.Loud {
		t.Fatalf("unvalidated grant must be quiet: %+v", s)
	}
}

func TestCollectLoudnessGraphQL(t *testing.T) {
	gqlReq := func(q string) string {
		return `{"query": "` + strings.ReplaceAll(q, `"`, `\"`) + `", "variables": {}}`
	}
	signals := Collect([]models.Exchange{
		lx("alice", "POST", "http://127.0.0.1:4000/graphql", 200,
			gqlReq(`{ me { id passwordHash api_key } }`),
			`{"data":{"me":{"id":"1","passwordHash":"x","api_key":"y"}}}`),
	}, nil)
	s := findSignal(t, signals, "graphql", "sensitive_field_served")
	if s.Loud {
		t.Fatalf("graphql sensitive-served must be quiet: %+v", s)
	}
	signals = Collect([]models.Exchange{
		lx("alice", "POST", "http://127.0.0.1:4000/graphql", 200,
			gqlReq(`mutation { updateProfile(name: "a") { id } }`),
			`{"data":{"updateProfile":{"id":"1"}}}`),
		lx("bob", "POST", "http://127.0.0.1:4000/graphql", 200,
			gqlReq(`mutation { updateProfile(name: "b") { id } }`),
			`{"data":{"updateProfile":{"id":"2"}}}`),
	}, nil)
	s = findSignal(t, signals, "graphql", "mutation_multi_identity")
	if s.Loud {
		t.Fatalf("graphql mutation-multi must be quiet: %+v", s)
	}
}

func TestCollectLoudnessWebsocketRecoveryUpload(t *testing.T) {
	signals := Collect([]models.Exchange{
		lx("alice", "GET", "wss://chat.example.test/ws", 101, "", ""),
		lx("bob", "GET", "wss://chat.example.test/ws", 200, "", ""),
	}, nil)
	s := findSignal(t, signals, "websocket", "cross_identity_served")
	if s.Loud {
		t.Fatalf("websocket cross-identity served must be quiet: %+v", s)
	}
	signals = Collect([]models.Exchange{
		lx("bob", "GET", "http://lab/forgot", 200, "", "{}"),
		lx("alice", "GET", "http://lab/forgot", 200, "", "{}"),
	}, nil)
	s = findSignal(t, signals, "recovery", "recovery_served_cross_identity")
	if s.Loud {
		t.Fatalf("recovery served cross-identity must be quiet: %+v", s)
	}
	multipart := "------WebKitFormBoundary7MA4YWxkTrZu0gW\r\n" +
		"Content-Disposition: form-data; name=\"file\"; filename=\"portrait.svg\"\r\n" +
		"Content-Type: application/octet-stream\r\n\r\n<bytes>\r\n" +
		"------WebKitFormBoundary7MA4YWxkTrZu0gW--\r\n"
	signals = Collect([]models.Exchange{
		lx("alice", "POST", "https://app.example.test/avatar", 200, multipart, ""),
	}, nil)
	s = findSignal(t, signals, "upload", "svg_upload_served")
	if s.Loud {
		t.Fatalf("svg upload served must be quiet: %+v", s)
	}
}

func TestCollectLoudnessAPIKeyLeakResponseBody(t *testing.T) {
	signals := Collect([]models.Exchange{
		lx("alice", "GET", "https://api.example.test/settings", 200, "",
			`{"k":"`+"gl"+"pat-"+strings.Repeat("Z", 20)+`"}`),
	}, nil)
	s := findSignal(t, signals, "apikeyleak", "key_in_response_body")
	if s.Loud {
		t.Fatalf("key in response body must be quiet (needs cross-identity proof to be loud): %+v", s)
	}
}

func TestCollectLoudnessCORSPreflightCacheOAuth(t *testing.T) {
	signals := Collect([]models.Exchange{
		lx("alice", "GET", "http://lab/api/echo?origin=https://evil.example", 200, "",
			`{"allowed":"https://evil.example"}`),
	}, nil)
	s := findSignal(t, signals, "corspreflight", "origin_param_reflected")
	if !s.Loud {
		t.Fatalf("reflected origin param must be loud: %+v", s)
	}
	signals = Collect([]models.Exchange{
		lx("alice", "GET", "https://app.example.test/account.css", 200, "",
			`{"access_token":"x","owner":"alice"}`),
	}, nil)
	s = findSignal(t, signals, "cachedeception", "private_with_static_suffix_served")
	if !s.Loud {
		t.Fatalf("private response with a static suffix must be loud: %+v", s)
	}
	signals = Collect([]models.Exchange{
		lx("alice", "GET", "https://app.example.test/profile/avatar.png", 200, "",
			"body { color: red; }"),
	}, nil)
	s = findSignal(t, signals, "cachedeception", "static_suffix_served")
	if s.Loud {
		t.Fatalf("static suffix without private data must be quiet: %+v", s)
	}
	signals = Collect([]models.Exchange{
		lx("alice", "GET", "https://auth.example.test/oauth2/authorize?response_type=code&scope=openid+profile", 200, "", ""),
	}, nil)
	s = findSignal(t, signals, "oauth", "pkce_missing_served")
	if s.Loud {
		t.Fatalf("PKCE-missing authorize must be quiet (the authorize endpoint itself is not proof of a flow): %+v", s)
	}
}

func TestCollectLoudnessAPICostAndSignedURL(t *testing.T) {
	big := strings.Repeat("x", 1000001)
	expensive := strings.Repeat("y", 100001)
	exchanges := []models.Exchange{
		lx("alice", "GET", "http://h.test/api/export", 200, "", big),
	}
	for i := 0; i < 5; i++ {
		exchanges = append(exchanges,
			lx("alice", "GET", "http://h.test/api/report?token=<redacted>", 200, "", expensive))
	}
	signals := Collect(exchanges, nil)
	// A big response alone is quiet: the loud cost
	// signals are the unbounded-request shapes (large
	// page served, unpaginated list, expensive
	// GraphQL), not the size of one answer.
	s := findSignal(t, signals, "apicost", "large_response_served")
	if s.Loud {
		t.Fatalf("large response served must be quiet: %+v", s)
	}
	s = findSignal(t, signals, "apicost", "repeated_expensive_request")
	if s.Loud {
		t.Fatalf("repeated expensive must be quiet: %+v", s)
	}
	signals = Collect([]models.Exchange{
		lx("alice", "GET", "https://b2.example.test/o?X-Amz-Expires=172800&X-Amz-Signature=x", 200, "", ""),
		lx("alice", "GET", "https://b3.example.test/o?Signature=x", 200, "", ""),
	}, nil)
	// Extended and no-expiry are quiet too; only a
	// long-lived URL (30+ days) is loud.
	s = findSignal(t, signals, "signedurl", "signed_url_extended_lifetime")
	if s.Loud {
		t.Fatalf("extended signed URL must be quiet: %+v", s)
	}
	s = findSignal(t, signals, "signedurl", "signed_url_no_expiry")
	if s.Loud {
		t.Fatalf("signed URL without expiry must be quiet: %+v", s)
	}
}

func TestCollectLoudnessBizflow(t *testing.T) {
	exchanges := []models.Exchange{}
	for i := 0; i < 5; i++ {
		exchanges = append(exchanges,
			lx("alice", "POST", "https://shop.example.test/api/coupon/redeem", 200,
				`{"code": "WELCOME10"}`, ""))
	}
	signals := Collect(exchanges, nil)
	s := findSignal(t, signals, "bizflow", "bizflow_repeated_use")
	if !s.Loud {
		t.Fatalf("repeated one-time use must be loud: %+v", s)
	}
	// Distributed: five distinct identities, one hit each.
	ids := []string{"u1", "u2", "u3", "u4", "u5"}
	dist := []models.Exchange{}
	for _, id := range ids {
		dist = append(dist, lx(id, "POST", "https://shop.example.test/api/coupon/redeem", 200,
			`{"code": "WELCOME10"}`, ""))
	}
	signals = Collect(dist, nil)
	s = findSignal(t, signals, "bizflow", "bizflow_distributed_use")
	if !s.Loud {
		t.Fatalf("distributed use must be loud: %+v", s)
	}
}

func TestCollectLoudnessBulk(t *testing.T) {
	specText := `{
  "openapi": "3.0.0",
  "info": {"title": "t", "version": "1"},
  "paths": {
    "/api/documents/batch": {
      "post": {
        "operationId": "batchDocuments",
        "security": [],
        "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"document_ids": {"type": "array", "items": {"type": "integer"}}}}}}},
        "responses": {"200": {"description": "ok"}, "207": {"description": "multi-status"}}
      }
    },
    "/api/documents/{id}": {
      "get": {
        "operationId": "getDocument",
        "security": [{"bearerAuth": []}],
        "responses": {"200": {"description": "ok"}}
      }
    },
    "/api/orders/bulk-update": {
      "put": {
        "operationId": "bulkUpdateOrders",
        "security": [{"bearerAuth": []}],
        "requestBody": {"content": {"application/json": {"schema": {"type": "array", "items": {"type": "object", "properties": {"id": {"type": "integer"}}}}}}},
        "responses": {"200": {"description": "ok"}}
      }
    },
    "/api/orders/{id}": {
      "get": {
        "operationId": "getOrder",
        "security": [{"bearerAuth": []}],
        "responses": {"200": {"description": "ok"}}
      }
    }
  }
}`
	var spec map[string]any
	if err := json.Unmarshal([]byte(specText), &spec); err != nil {
		t.Fatalf("spec: %v", err)
	}
	// AuthWeaker: the batch op is public while its
	// sibling requires bearer <redacted> — loud.
	signals := Collect(nil, spec)
	s := findSignal(t, signals, "bulk", "auth_weaker_than_single")
	if !s.Loud {
		t.Fatalf("bulk auth-weaker must be loud: %+v", s)
	}
	// VisibilityUnverifiable: all-200 bulk-update with
	// no 207 and no mixed statuses — quiet.
	signals = Collect([]models.Exchange{
		lx("alice", "PUT", "http://127.0.0.1:3000/api/orders/bulk-update", 200,
			`{"items": [{"id": 1}, {"id": 2}]}`, ""),
	}, spec)
	s = findSignal(t, signals, "bulk", "per_item_auth_unverifiable")
	if s.Loud {
		t.Fatalf("bulk visibility-unverifiable must be quiet: %+v", s)
	}
}

func TestRemediationNewVerdicts(t *testing.T) {
	// The two bizflow verdicts and the pageable
	// large-unpaged-body verdict added in the extra
	// session must each have a non-empty fix, not the
	// generic fallback.
	for _, tc := range []struct{ module, verdict, contains string }{
		{"bizflow", "bizflow_repeated_use", "idempotent"},
		{"bizflow", "bizflow_distributed_use", "velocity"},
		{"pageable", "pageable_large_unpaged_body", "cap"},
	} {
		got := Remediation(tc.module, tc.verdict)
		if got == "" || !strings.Contains(strings.ToLower(got), strings.ToLower(tc.contains)) {
			t.Errorf("Remediation(%s, %s) = %q, want it to mention %q", tc.module, tc.verdict, got, tc.contains)
		}
	}
}
