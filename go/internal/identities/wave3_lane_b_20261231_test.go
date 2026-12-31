package identities

import (
	"encoding/base64"
	"fmt"
	"testing"
)

func wave3JWT(payload, sig string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"HS256"}`)) + "." + enc([]byte(payload)) + "." + sig
}

func wave3Pair(a, b map[any]any) map[any]any {
	return map[any]any{"identities": []any{
		map[any]any{"label": "alice", "auth_headers": a},
		map[any]any{"label": "bob", "auth_headers": b},
	}}
}

// Wave3 lane B: one account wearing two labels through
// refreshed JWTs (same sub, new signature/expiry), a
// DOMAIN\user Basic spelling, or a double-encoded
// session cookie loaded as two identities.
func TestWave3LaneBSamePrincipalSpellings(t *testing.T) {
	a := wave3JWT(`{"iss":"https://idp.example","sub":"user-1","exp":111}`, "sigAAA")
	b := wave3JWT(`{"iss":"https://idp.example","sub":"user-1","exp":222}`, "sigBBB")
	if _, err := ParseIdentities(wave3Pair(
		map[any]any{"Authorization": "Bearer " + a},
		map[any]any{"Authorization": "Bearer " + b})); err == nil {
		t.Errorf("same-sub JWTs loaded as two identities")
	}
	// Different subjects stay distinct.
	c := wave3JWT(`{"iss":"https://idp.example","sub":"user-2","exp":111}`, "sigCCC")
	if _, err := ParseIdentities(wave3Pair(
		map[any]any{"Authorization": "Bearer " + a},
		map[any]any{"Authorization": "Bearer " + c})); err != nil {
		t.Errorf("distinct-sub JWTs refused: %v", err)
	}
	basic := func(s string) string {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(s))
	}
	if _, err := ParseIdentities(wave3Pair(
		map[any]any{"Authorization": basic(`CORP\alice:pass1`)},
		map[any]any{"Authorization": basic(`alice:pass2`)})); err == nil {
		t.Errorf("DOMAIN\\alice and alice loaded as two identities")
	}
	cookies := map[any]any{"identities": []any{
		map[any]any{"label": "alice", "cookies": map[any]any{"session": "abc%252Fdef123"}},
		map[any]any{"label": "bob", "cookies": map[any]any{"session": "abc%2Fdef123"}},
	}}
	if _, err := ParseIdentities(cookies); err == nil {
		t.Errorf("double-encoded session cookie loaded as two identities")
	}
}

// Bounded material: identity count and per-identity
// header count refuse hostile configs.
func TestWave3LaneBBoundedMaterial(t *testing.T) {
	entries := []any{}
	for i := 0; i < 300; i++ {
		entries = append(entries, map[any]any{
			"label":   fmt.Sprintf("user%d", i),
			"cookies": map[any]any{"session": fmt.Sprintf("sessvalue%d", i)},
		})
	}
	if _, err := ParseIdentities(map[any]any{"identities": entries}); err == nil {
		t.Errorf("300 identities loaded, want cap refusal")
	}
	headers := map[any]any{"Authorization": "Bearer tokenvalue1"}
	for i := 0; i < 200; i++ {
		headers[fmt.Sprintf("X-Extra-%d", i)] = "value"
	}
	if _, err := ParseIdentities(wave3Pair(headers,
		map[any]any{"Authorization": "Bearer tokenvalue2"})); err == nil {
		t.Errorf("200 auth headers loaded, want cap refusal")
	}
}

// Accent-spelled duplicate labels refuse at load, the
// same fold replay and the GraphQL inventory apply.
func TestWave3LaneBAccentDuplicateLabel(t *testing.T) {
	data := map[any]any{"identities": []any{
		map[any]any{"label": "alicé", "cookies": map[any]any{"session": "sessvalue1"}},
		map[any]any{"label": "alice", "cookies": map[any]any{"session": "sessvalue2"}},
	}}
	if _, err := ParseIdentities(data); err == nil {
		t.Errorf("alicé/alice loaded as two identities")
	}
}

// Numeric-sub JWTs name the same principal too.
func TestWave3LaneBNumericSubJWT(t *testing.T) {
	a := wave3JWT(`{"sub":12345,"exp":111}`, "sigAAA")
	b := wave3JWT(`{"sub":12345,"exp":222}`, "sigBBB")
	if _, err := ParseIdentities(wave3Pair(
		map[any]any{"Authorization": "Bearer " + a},
		map[any]any{"Authorization": "Bearer " + b})); err == nil {
		t.Errorf("numeric-sub JWTs loaded as two identities")
	}
}
