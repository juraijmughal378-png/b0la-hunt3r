package identities

import "testing"

// Lane L 2026-12-31: credential material parked in a
// top-level YAML field, or in compound entry fields the
// loader does not read (auth_cookie, cookie_value, ...),
// was silently ignored while the identity rode on its
// remaining material.
func TestLaneL20261231UnreadCredentialFieldsRefused(t *testing.T) {
	entry := func(extra string) map[any]any {
		return map[any]any{"identities": []any{
			map[any]any{"label": "alice", extra: "parked-material",
				"auth_headers": map[any]any{"Authorization": "Bearer alice-material"}},
			map[any]any{"label": "bob",
				"auth_headers": map[any]any{"Authorization": "Bearer bob-material"}},
		}}
	}
	for _, field := range []string{
		"auth_cookie", "cookie_value", "session_value",
		"login_cookie", "auth_value",
	} {
		if _, err := ParseIdentities(entry(field)); err == nil {
			t.Errorf("entry field %q silently ignored", field)
		}
	}
	top := entry("team")
	top["api_key"] = "parked-material"
	if _, err := ParseIdentities(top); err == nil {
		t.Error("top-level api_key silently ignored")
	}
	// Positive control: ordinary metadata still loads.
	if _, err := ParseIdentities(entry("team")); err != nil {
		t.Errorf("ordinary metadata refused: %v", err)
	}
}

// Lane L: assertion headers beyond the named list
// (impersonate-user, authenticated-user, actor/principal id)
// name the principal just as X-User-Id does; two labels
// asserting the same principal are one account.
func TestLaneL20261231AssertionHeadersArePrincipal(t *testing.T) {
	for _, header := range []string{
		"X-Impersonate-User", "X-Authenticated-User",
		"X-Actor-Id", "X-Principal-Id",
	} {
		data := map[any]any{"identities": []any{
			map[any]any{"label": "alice", "auth_headers": map[any]any{
				"Authorization": "Bearer alice-material", header: "user-7"}},
			map[any]any{"label": "bob", "auth_headers": map[any]any{
				"Authorization": "Bearer bob-material", header: "user-7"}},
		}}
		if _, err := ParseIdentities(data); err == nil {
			t.Errorf("shared %s loaded as two principals", header)
		}
	}
	// Positive controls: different asserted principals, and a
	// shared tenant beside distinct sessions, still load.
	data := map[any]any{"identities": []any{
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"Authorization":      "Bearer alice-material",
			"X-Impersonate-User": "user-7", "X-Tenant-Id": "tenant-1"}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"Authorization":      "Bearer bob-material",
			"X-Impersonate-User": "user-8", "X-Tenant-Id": "tenant-1"}},
	}}
	if _, err := ParseIdentities(data); err != nil {
		t.Errorf("distinct principals refused: %v", err)
	}
}

// Lane L wave 2: dot-spelled assertion headers name the same
// principal as the hyphen spelling (the recorder already
// folds dots when judging identity auth names).
func TestLaneL20261231DotSpelledAssertionHeaderIsPrincipal(t *testing.T) {
	data := map[any]any{"identities": []any{
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"Authorization": "Bearer alice-material", "X.User.Id": "user-7"}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"Authorization": "Bearer bob-material", "X-User-Id": "user-7"}},
	}}
	if _, err := ParseIdentities(data); err == nil {
		t.Error("shared dot-spelled assertion header loaded as two principals")
	}
	// Positive control: different asserted principals load.
	data["identities"].([]any)[1].(map[any]any)["auth_headers"].(map[any]any)["X-User-Id"] = "user-8"
	if _, err := ParseIdentities(data); err != nil {
		t.Errorf("distinct principals refused: %v", err)
	}
}

// Lane L wave 3: an API key spelled X_Api_Key is the same
// sole credential as X-Api-Key for usability/distinctness.
func TestLaneL20261231UnderscoreAPIKeySoleCredential(t *testing.T) {
	mk := func(aliceKey, bobKey string) map[any]any {
		return map[any]any{"identities": []any{
			map[any]any{"label": "alice", "auth_headers": map[any]any{"X_Api_Key": aliceKey}},
			map[any]any{"label": "bob", "auth_headers": map[any]any{"X-Api-Key": bobKey}},
		}}
	}
	if _, err := ParseIdentities(mk("key-one", "key-one")); err == nil {
		t.Error("shared sole API key loaded as two principals")
	}
	if _, err := ParseIdentities(mk("key-one", "key-two")); err != nil {
		t.Errorf("distinct sole API keys refused: %v", err)
	}
}

// Lane L wave 5: bracket/dot spellings of a known field
// are unread variants, not silently ignored metadata.
func TestLaneL20261231BracketFieldSpellingRefused(t *testing.T) {
	for _, field := range []string{"auth[headers]", "auth.headers"} {
		data := map[any]any{"identities": []any{
			map[any]any{"label": "alice", field: "parked",
				"auth_headers": map[any]any{"Authorization": "Bearer alice-material"}},
			map[any]any{"label": "bob",
				"auth_headers": map[any]any{"Authorization": "Bearer bob-material"}},
		}}
		if _, err := ParseIdentities(data); err == nil {
			t.Errorf("field %q silently ignored", field)
		}
	}
}

// Lane L wave 11: an unsigned user_id cookie asserts the
// principal just as a session cookie does.
func TestLaneL20261231UserIDCookieIsPrincipal(t *testing.T) {
	mk := func(aliceID, bobID string) map[any]any {
		return map[any]any{"identities": []any{
			map[any]any{"label": "alice",
				"auth_headers": map[any]any{"Authorization": "Bearer alice-material"},
				"cookies":      map[any]any{"user_id": aliceID}},
			map[any]any{"label": "bob",
				"auth_headers": map[any]any{"Authorization": "Bearer bob-material"},
				"cookies":      map[any]any{"user_id": bobID}},
		}}
	}
	if _, err := ParseIdentities(mk("7", "7")); err == nil {
		t.Error("shared user_id cookie loaded as two principals")
	}
	if _, err := ParseIdentities(mk("7", "8")); err != nil {
		t.Errorf("distinct user_id cookies refused: %v", err)
	}
}

// Lane L wave 14: switch-user assertion header.
func TestLaneL20261231SwitchUserHeaderIsPrincipal(t *testing.T) {
	data := map[any]any{"identities": []any{
		map[any]any{"label": "alice", "auth_headers": map[any]any{
			"Authorization": "Bearer alice-material", "X-Switch-User": "user-7"}},
		map[any]any{"label": "bob", "auth_headers": map[any]any{
			"Authorization": "Bearer bob-material", "X-Switch-User": "user-7"}},
	}}
	if _, err := ParseIdentities(data); err == nil {
		t.Error("shared X-Switch-User loaded as two principals")
	}
}

// Lane L wave 17: name/value credential parked on an entry.
func TestLaneL20261231NameValueEntryRefused(t *testing.T) {
	data := map[any]any{"identities": []any{
		map[any]any{"label": "alice", "name": "api_key", "value": "parked",
			"auth_headers": map[any]any{"Authorization": "Bearer alice-material"}},
		map[any]any{"label": "bob",
			"auth_headers": map[any]any{"Authorization": "Bearer bob-material"}},
	}}
	if _, err := ParseIdentities(data); err == nil {
		t.Error("name/value credential entry silently ignored")
	}
}

// Lane L wave 26: YAML anchor sharing one credential
// across labels, and a top-level merge key.
func TestLaneL20261231YAMLAnchorAndMergeRefused(t *testing.T) {
	shared := "identities:\n" +
		"  - label: alice\n    auth_headers:\n      Authorization: &tok \"Bearer shared-material\"\n" +
		"  - label: bob\n    auth_headers:\n      Authorization: *tok\n"
	if _, err := LoadIdentities(writeConfig(t, shared)); err == nil {
		t.Error("anchor-shared credential loaded as two principals")
	}
	merged := "<<: {team: blue}\nidentities:\n" +
		"  - label: alice\n    auth_headers: {Authorization: \"Bearer alice-material\"}\n" +
		"  - label: bob\n    auth_headers: {Authorization: \"Bearer bob-material\"}\n"
	if _, err := LoadIdentities(writeConfig(t, merged)); err == nil {
		t.Error("top-level merge key silently ignored")
	}
}

// Lane L wave 28: case-variant user_id cookie.
func TestLaneL20261231CaseVariantUserIDCookie(t *testing.T) {
	data := map[any]any{"identities": []any{
		map[any]any{"label": "alice",
			"auth_headers": map[any]any{"Authorization": "Bearer alice-material"},
			"cookies":      map[any]any{"User_ID": "7"}},
		map[any]any{"label": "bob",
			"auth_headers": map[any]any{"Authorization": "Bearer bob-material"},
			"cookies":      map[any]any{"user_id": "7"}},
	}}
	if _, err := ParseIdentities(data); err == nil {
		t.Error("case-variant shared user_id cookie loaded")
	}
}

// Lane L wave 30: percent-encoded unread credential field.
func TestLaneL20261231EncodedUnreadFieldRefused(t *testing.T) {
	data := map[any]any{
		"api%5Fkey": "parked",
		"identities": []any{
			map[any]any{"label": "alice",
				"auth_headers": map[any]any{"Authorization": "Bearer alice-material"}},
			map[any]any{"label": "bob",
				"auth_headers": map[any]any{"Authorization": "Bearer bob-material"}},
		},
	}
	if _, err := ParseIdentities(data); err == nil {
		t.Error("encoded unread credential field silently ignored")
	}
}

// Lane L wave 32: top-level name/value credential.
func TestLaneL20261231TopLevelNameValueRefused(t *testing.T) {
	data := map[any]any{
		"name": "api_key", "value": "parked",
		"identities": []any{
			map[any]any{"label": "alice",
				"auth_headers": map[any]any{"Authorization": "Bearer alice-material"}},
			map[any]any{"label": "bob",
				"auth_headers": map[any]any{"Authorization": "Bearer bob-material"}},
		},
	}
	if _, err := ParseIdentities(data); err == nil {
		t.Error("top-level name/value credential silently ignored")
	}
}
