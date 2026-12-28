package models

import (
	"encoding/json"
	"strings"
	"testing"
)

// Review 2026-12-28 (wave F): credential leaks a
// read-only audit verified against the previous code.

// The canary-sha256: prefix exempted any glued run
// from scrubbing; only a real 64-hex hash is safe.
func TestReview20261228CanaryPrefixBypass(t *testing.T) {
	out := Finding{Title: "canary-sha256:" + reviewJWT}.String()
	if strings.Contains(out, reviewSig) {
		t.Errorf("canary-sha256 prefix leaked JWT: %s", out)
	}
	h := HeaderRecord{Name: "x-custom", Present: true,
		Value: "canary-sha256:password=hunter2xyz"}
	if strings.Contains(h.String(), "hunter2xyz") {
		t.Errorf("canary-sha256 prefix leaked password: %s", h.String())
	}

	// Positive control: a genuine hash stays readable.
	hash := "canary-sha256:" + strings.Repeat("a1", 32)
	out = Finding{Title: hash}.String()
	if !strings.Contains(out, hash) {
		t.Errorf("genuine canary hash masked: %s", out)
	}
}

// Space/JSON-separated credential phrases: the common
// log format password: hunter2 leaked while
// password=hunter2 was caught.
func TestReview20261228CredentialPhrases(t *testing.T) {
	for _, title := range []string{
		"login failed password: hunter2xyz end",
		`{"password": "hunter2xyz"}`,
		"token: abc123XYZ9",
		"Authorization: Bearer abc123XYZ9",
	} {
		out := Finding{Title: title}.String()
		if strings.Contains(out, "hunter2xyz") ||
			strings.Contains(out, "abc123XYZ9") {
			t.Errorf("credential phrase leaked: %q -> %s", title, out)
		}
	}

	// Positive controls: ordinary prose stays readable.
	out := Finding{Title: "password policy: minimum length 12"}.String()
	if !strings.Contains(out, "minimum") {
		t.Errorf("ordinary prose masked: %s", out)
	}
}

// OwnedObject.ObjectID was marker-scrubbed only; a
// token grabbed as an ID printed verbatim.
func TestReview20261228OwnedObjectIDToken(t *testing.T) {
	o := OwnedObject{ObjectID: reviewJWT, OwnerLabel: "alice"}
	if strings.Contains(o.String(), reviewSig) {
		t.Errorf("ObjectID JWT leaked in String: %s", o.String())
	}
	raw, err := json.Marshal(o)
	if err != nil || strings.Contains(string(raw), reviewSig) {
		t.Errorf("ObjectID JWT leaked in JSON: %s %v", raw, err)
	}

	// Positive control: ordinary IDs stay printable.
	o = OwnedObject{ObjectID: "note-42", OwnerLabel: "alice"}
	if !strings.Contains(o.String(), "note-42") {
		t.Errorf("ordinary ObjectID masked: %s", o.String())
	}
}

// Concatenated credential header names leaked through
// HeaderRecord rendering and HeaderValue.
func TestReview20261228SensitiveHeaderNames(t *testing.T) {
	for _, name := range []string{
		"x-passcode", "x-totp", "x-nonce", "SecretKey",
		"appsecret", "userpassword", "bearertoken",
	} {
		h := HeaderRecord{Name: name, Present: true, Value: "hunter2xyz"}
		if strings.Contains(h.String(), "hunter2xyz") {
			t.Errorf("%s leaked in String: %s", name, h.String())
		}
		if v, ok := HeaderValue([]HeaderRecord{h}, name); ok && v != "" {
			t.Errorf("%s value returned by HeaderValue", name)
		}
	}

	// Positive controls: ordinary headers stay readable.
	h := HeaderRecord{Name: "content-type", Present: true, Value: "application/json"}
	if v, ok := HeaderValue([]HeaderRecord{h}, "content-type"); !ok ||
		v != "application/json" {
		t.Errorf("content-type value lost: %q %v", v, ok)
	}
}
