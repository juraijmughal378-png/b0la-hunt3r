package models

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Hardening 2026-12-19. Adversarial spellings that used
// to ride through redaction verbatim: a token glued to
// '&', '%', a tab or a non-breaking space (none of them
// were in the punctuation list the run check split on),
// a short opaque ID as a name=value value, token halves
// split by a backslash, a hyphen-joined token label in
// a host, sensitive header names spelled with
// underscores/plurals/lookalikes, invisible format
// characters in an identity label, and JSON marshaling
// of an Identity (which exported its auth material).

func TestHardening20261219GluedTokenAndIDSeparators(t *testing.T) {
	token := "Ab3dEf6hIjKlMnOpQrStUvWx"
	for _, segment := range []string{
		token + "&x",
		"x&" + token,
		token + "%",
		"\t" + token,
		token + "\n",
		"\u00a0" + token, // non-breaking space glue
		token + "\u00a0x",
	} {
		if got := FoldPathSegment(segment); got != "{redacted}" {
			t.Errorf("FoldPathSegment(%q) = %q, want {redacted}", segment, got)
		}
	}
	for _, segment := range []string{
		"%" + token,          // %Ab is a valid escape; folds as ID
		"x&a1b2c3d4e5",       // opaque ID glued by '&'
		"session=a1b2c3d4e5", // short opaque name=value value
		"id=123456",          // numeric name=value value
		`Ab3dEf6hIjKl\MnOpQrStUvWx`,
		"Ab3dEf6hIjKl/MnOpQrStUvWx",
	} {
		if got := FoldPathSegment(segment); got != "{id}" {
			t.Errorf("FoldPathSegment(%q) = %q, want {id}", segment, got)
		}
	}
	// Ordinary glued route structure stays verbatim.
	for _, segment := range []string{
		"fish&chips", "page=2", "sort=created_at",
		"users/documents", "lang=en-US", "date=2026-01-01",
	} {
		if got := FoldPathSegment(segment); got != segment {
			t.Errorf("FoldPathSegment(%q) = %q, want unchanged", segment, got)
		}
	}
}

func TestHardening20261219RedactURLEncodedGlueAndHost(t *testing.T) {
	cases := map[string]string{
		// Percent-decoding puts '&', a tab and a
		// backslash inside the path segment; the token
		// must still fold.
		"https://api.example.test/reset/Ab3dEf6hIjKlMnOpQrStUvWx%26x": "https://api.example.test/reset/{redacted}",
		"https://api.example.test/reset/%09Ab3dEf6hIjKlMnOpQrStUvWx":  "https://api.example.test/reset/{redacted}",
		"https://api.example.test/reset/Ab3dEf6hIjKl%5cMnOpQrStUvWx":  "https://api.example.test/reset/{id}",
		"https://api.example.test/reset/session%3Da1b2c3d4e5":         "https://api.example.test/reset/{id}",
		// Hyphen-joined token label in the host: the
		// slug guard must not keep a credential-shaped
		// subdomain verbatim.
		"https://ab3d-ef6h-ijkl-mnop-qrst-uvwx.example.test/api": "https://{redacted}.example.test/api",
		// A token in the last host label folds without
		// eating the port; ordinary hosts keep theirs.
		"https://example.Ab3dEf6hIjKlMnOpQrStUvWx:8443/api": "https://example.{redacted}:8443/api",
		"https://api.example.test:8443/api/users":           "https://api.example.test:8443/api/users",
		"https://[::1]:8443/api/users":                      "https://[::1]:8443/api/users",
		// Opaque URLs carry their payload outside the
		// path; nothing of it may render.
		"mailto:alice@example.test":                                 "/",
		"data:text/plain,fixture-secret":                            "/",
		"https://api.example.test/api?token=fixture-secret#fixture": "https://api.example.test/api",
	}
	for raw, want := range cases {
		if got := RedactURL(raw); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", raw, got, want)
		}
		if strings.Contains(RedactURL(raw), "fixture-secret") {
			t.Errorf("RedactURL(%q) leaked the fixture secret", raw)
		}
	}
}

func TestHardening20261219SensitiveHeaderSpellings(t *testing.T) {
	names := []string{
		"x_api_key", "api_key", "x.api.key", "api-keys",
		"x-credentials", "www-authenticate", "authentication",
		"x-authentication", "ocp-apim-subscription-key",
		"x-access-key", "x-sessionid", "jsessionid",
		"x-jwt", "x-passphrase", "x-pwd", "x-secrets",
		"x-tokens", "cookies", "authorization:",
		"authori\u200bzation", // zero-width splice
		"ａｕｔｈｏｒｉｚａｔｉｏｎ",       // fullwidth spelling
		"\u00a0authorization", // NBSP padding
		"proxy_authorization", "x-client-secret",
	}
	for _, name := range names {
		headers := []HeaderRecord{{Name: name, Present: true, Value: "fixture-secret"}}
		if v, ok := HeaderValue(headers, name); ok || v != "" {
			t.Errorf("HeaderValue(%q) = %q,%v, want redacted", name, v, ok)
		}
		if vs := HeaderValues(headers, name); len(vs) != 0 {
			t.Errorf("HeaderValues(%q) = %v, want none", name, vs)
		}
		if !HasHeader(headers, name) {
			t.Errorf("HasHeader(%q) = false, presence is still known", name)
		}
	}
	// Policy headers that merely mention credentials or
	// security stay readable, as before.
	headers := []HeaderRecord{
		{Name: "access-control-allow-credentials", Present: true, Value: "true"},
		{Name: "strict-transport-security", Present: true, Value: "max-age=31536000"},
		{Name: "content-type", Present: true, Value: "application/json"},
	}
	for name, want := range map[string]string{
		"access-control-allow-credentials": "true",
		"strict-transport-security":        "max-age=31536000",
		"content-type":                     "application/json",
	} {
		if v, ok := HeaderValue(headers, name); !ok || v != want {
			t.Errorf("HeaderValue(%q) = %q,%v, want %q,true", name, v, ok, want)
		}
	}
}

func TestHardening20261219HeaderEmptyNameAndControlValue(t *testing.T) {
	// An empty/whitespace name matches nothing, even a
	// foreign record whose name is itself blank.
	headers := []HeaderRecord{{Name: " ", Present: true, Value: "fixture-secret"}}
	if HasHeader(headers, "") || HasHeader(headers, "  ") {
		t.Errorf("blank header name reported present")
	}
	if v, ok := HeaderValue(headers, ""); ok || v != "" {
		t.Errorf("blank header name returned %q,%v", v, ok)
	}
	if vs := HeaderValues(headers, ""); len(vs) != 0 {
		t.Errorf("blank header name returned values %v", vs)
	}
	// A value carrying CR/LF or other controls is a
	// log-forging payload, not a policy value: refuse
	// it at read time. A tab is legal field whitespace.
	ctrl := []HeaderRecord{
		{Name: "cache-control", Present: true, Value: "public\r\nX-Injected: fixture"},
		{Name: "vary", Present: true, Value: "Accept\x00Encoding"},
	}
	if v, ok := HeaderValue(ctrl, "cache-control"); ok || v != "" {
		t.Errorf("CRLF header value returned %q,%v", v, ok)
	}
	if vs := HeaderValues(ctrl, "vary"); len(vs) != 0 {
		t.Errorf("NUL header value returned %v", vs)
	}
	tab := []HeaderRecord{{Name: "cache-control", Present: true, Value: "public,\tmax-age=60"}}
	if v, ok := HeaderValue(tab, "cache-control"); !ok || v != "public,\tmax-age=60" {
		t.Errorf("tabbed header value = %q,%v, want kept", v, ok)
	}
}

func TestHardening20261219IdentityLabelAndJSONRedaction(t *testing.T) {
	id := Identity{
		Label:       "alice\u061c\u2060\U000e0041\u00ad\ufe0f\u180e\u206a\ufff9\U000e0100bob",
		Role:        RoleAdmin,
		AuthHeaders: map[string]string{"Authorization": "fixture-secret"},
		Cookies:     map[string]string{"session": "fixture-secret"},
	}
	s := id.String()
	for _, r := range []rune{'\u061c', '\u2060', '\U000e0041', '\u00ad', '\ufe0f', '\u180e', '\u206a', '\ufff9', '\U000e0100'} {
		if strings.ContainsRune(s, r) {
			t.Errorf("identity String kept invisible format char %U: %q", r, s)
		}
	}
	if strings.Contains(s, "fixture-secret") {
		t.Fatalf("identity String leaked auth material: %q", s)
	}
	// A label carrying field syntax is quoted, so it
	// cannot forge a second Role field in a log line.
	forged := Identity{Label: "alice, Role:admin", Role: RoleUser}.String()
	if !strings.HasPrefix(forged, `Identity{Label:"alice, Role:admin", Role:user,`) {
		t.Errorf("structural label not quoted: %q", forged)
	}
	// %#v / %v stay redacted, pointer included.
	for _, rendered := range []string{fmt.Sprintf("%v", id), fmt.Sprintf("%#v", &id)} {
		if strings.Contains(rendered, "fixture-secret") {
			t.Errorf("formatted identity leaked auth material: %q", rendered)
		}
	}
	// JSON marshaling must not export auth material,
	// directly, by pointer, or nested in a struct/map.
	for _, v := range []any{id, &id, map[string]any{"identity": id}} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal identity: %v", err)
		}
		if strings.Contains(string(raw), "fixture-secret") ||
			strings.Contains(string(raw), "AuthHeaders") ||
			strings.Contains(string(raw), "Cookies") {
			t.Errorf("JSON identity leaked auth material: %s", raw)
		}
		if !strings.Contains(string(raw), "alice") {
			t.Errorf("JSON identity lost its label: %s", raw)
		}
	}
}

func TestHardening20261219RoleLookalikesNeverPrivileged(t *testing.T) {
	for _, role := range []string{
		"admin\x00", "admin\n", "role:admin", "admin/",
		"\u00a0admin", "admin\u061c", "administrator",
		"root", "super-admin", "admin,user",
	} {
		if ValidRole(role) {
			t.Errorf("ValidRole(%q) = true, want false", role)
		}
		if got := (Identity{Role: role}).EffectiveRole(); got != RoleUser {
			t.Errorf("EffectiveRole(%q) = %q, want user", role, got)
		}
	}
	// The exact declared roles keep their meaning;
	// anonymous is never upgraded, undeclared defaults
	// to user for backward compatibility.
	if (Identity{Role: RoleAdmin}).EffectiveRole() != RoleAdmin ||
		(Identity{Role: RoleAnonymous}).EffectiveRole() != RoleAnonymous ||
		(Identity{}).EffectiveRole() != RoleUser {
		t.Errorf("exact role handling changed")
	}
}
