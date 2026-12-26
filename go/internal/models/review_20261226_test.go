package models

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// Adversarial review 2026-12-26: secret/marker redaction leaks.
const reviewJWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
const reviewSig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

func reviewNoLeak(t *testing.T, what string, v any, leaks ...string) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	for _, out := range []string{fmt.Sprintf("%v", v), fmt.Sprintf("%#v", v), string(raw)} {
		for _, leak := range leaks {
			if strings.Contains(out, leak) {
				t.Errorf("%s leaked %q in %s", what, leak, out)
			}
		}
	}
}

func TestReview20261226SecretPartsAndEncodings(t *testing.T) {
	// Label carrying only the JWT signature segment.
	reviewNoLeak(t, "identity jwt-sig label", Identity{
		Label:       "sig=" + reviewSig,
		AuthHeaders: map[string]string{"Authorization": "Bearer " + reviewJWT},
	}, reviewSig)
	// Label carrying only the cookie value half of name=value.
	reviewNoLeak(t, "identity cookie-value label", Identity{
		Label:   "valueonly-abc123XYZ9",
		Cookies: map[string]string{"session": "session=valueonly-abc123XYZ9; Path=/"},
	}, "valueonly-abc123XYZ9")
	// Percent-encoded secret in label / session name+source.
	reviewNoLeak(t, "identity pct label", Identity{
		Label:   "%73%65%63%72%65%74%76%61%6c%75%65",
		Cookies: map[string]string{"s": "secretvalue"},
	}, "%73%65", "secretvalue")
	reviewNoLeak(t, "session pct", SessionValue{
		Name: "%73%65%63%72%65%74%76%61%6c%75%65", Value: "secretvalue",
		SourceEndpoint: "GET http://h/x/%73%65%63%72%65%74%76%61%6c%75%65",
	}, "%73%65", "secretvalue")
	// Positive control: benign label survives.
	if out := (Identity{Label: "alice"}).String(); !strings.Contains(out, "alice") {
		t.Errorf("benign label lost: %s", out)
	}
}

func TestReview20261226MarkerSpellings(t *testing.T) {
	marker := "b0la-canary-0123456789abcdef0123456789abcdef"
	// Grouped hex body alone (no prefix) is the same secret.
	reviewNoLeak(t, "grouped hex body", OwnedObject{
		ObjectID: "01234567-89abcdef-01234567-89abcdef", CanaryMarker: marker,
	}, "01234567-89abcdef")
	// Percent-encoded custom (non-canonical) marker in a title.
	reviewNoLeak(t, "pct custom marker", Finding{
		Title: "custom%2dmarker%2dSECRET99", CanaryMarker: "custom-marker-SECRET99",
	}, "SECRET99")
}

func TestReview20261226TokenShapesAndEndpoints(t *testing.T) {
	reviewNoLeak(t, "finding title jwt", Finding{Title: "leak " + reviewJWT}, reviewSig)
	reviewNoLeak(t, "finding endpoint creds", Finding{
		Endpoint: "http://user:pass123@h/x?api_key=SECRETKEY123#frag",
	}, "pass123", "SECRETKEY123")
	reviewNoLeak(t, "owned endpoint query", OwnedObject{
		ObjectID: "42", SourceEndpoint: "GET http://h/reset?token=SECRETQUERY123",
	}, "SECRETQUERY123")
	reviewNoLeak(t, "header jwt value", HeaderRecord{
		Name: "x-custom", Present: true, Value: reviewJWT,
	}, reviewSig)
	reviewNoLeak(t, "header jwt name", HeaderRecord{
		Name: reviewJWT, Present: true, Value: "text/html",
	}, reviewSig)
	reviewNoLeak(t, "exchange label jwt", Exchange{
		IdentityLabel: reviewJWT, Method: "GET", URL: "http://h/x",
	}, reviewSig)
	// Positive controls: benign endpoint/header/label survive.
	o := OwnedObject{ObjectID: "1043", OwnerLabel: "alice", SourceEndpoint: "GET /api/documents/1043"}
	if out := o.String(); !strings.Contains(out, "/api/documents/1043") || !strings.Contains(out, "alice") {
		t.Errorf("benign owned object mangled: %s", out)
	}
	h := HeaderRecord{Name: "content-type", Present: true, Value: "application/json"}
	if out := h.String(); !strings.Contains(out, "application/json") {
		t.Errorf("benign header mangled: %s", out)
	}
}

func TestReview20261226MemoSecretKeys(t *testing.T) {
	for _, key := range []string{
		"password=hunter2xyz", "Bearer abc123XYZ", "session=abc123XYZ",
		"token:abc123XYZ", "alice:hunter2xyz",
	} {
		if MemoKeySafe(key) {
			t.Errorf("MemoKeySafe(%q) = true, want false", key)
		}
		var cache sync.Map
		var size atomic.Int64
		if MemoStore(&cache, &size, 8, key, true) {
			t.Errorf("MemoStore retained secret-shaped key %q", key)
		}
	}
	// A secret-shaped string value must not be retained either.
	var cache sync.Map
	var size atomic.Int64
	if MemoStore(&cache, &size, 8, "users", reviewJWT) {
		t.Error("MemoStore retained secret-shaped value")
	}
	if MemoHashStore(&cache, &size, 8, "users", reviewJWT) {
		t.Error("MemoHashStore retained secret-shaped value")
	}
	// Positive controls: vocabulary keys/values still store.
	if !MemoKeySafe("users") || !MemoStore(&cache, &size, 8, "users", "users") {
		t.Error("benign memo key/value refused")
	}
}
