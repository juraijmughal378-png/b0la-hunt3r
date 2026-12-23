package jwtclaims

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func laneQInventory(t *testing.T, auth string) *models.JwtClaimInventory {
	t.Helper()
	inv := InventoryForIdentity(models.Identity{
		Label:       "alice",
		AuthHeaders: map[string]string{"Authorization": auth},
	})
	if inv == nil {
		t.Fatal("inventory nil")
	}
	return inv
}

func laneQToken(headerJSON, payloadJSON string) string {
	enc := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	return enc(headerJSON) + "." + enc(payloadJSON) + ".c2ln"
}

// Lane Q (2026-12-23): a single-case letter+digit secret
// wearing a claim name's clothes recorded verbatim;
// ordinary vocabulary with a separator or no digit
// still records.
func TestLaneQSecretShapedClaimNameSingleCase(t *testing.T) {
	for _, name := range []string{
		"abcdefghij1234567890abcd", "ABCDEFGHIJ1234567890ABCD",
	} {
		if got := sanitiseClaimName(name); got != "{claim}" {
			t.Errorf("sanitiseClaimName(%q) = %q, want {claim}", name, got)
		}
		if got := normalizeLabel(name); got != "{redacted}" {
			t.Errorf("normalizeLabel(%q) = %q, want {redacted}", name, got)
		}
	}
	for _, name := range []string{
		"preferred_username", "organizationIdentifier",
		"tenant_id_2026", "alice",
	} {
		if got := sanitiseClaimName(name); got != name {
			t.Errorf("sanitiseClaimName(%q) = %q, want verbatim", name, got)
		}
	}
}

// Lane Q: singular permission/privilege, member_of and
// super-admin spellings carry authorisation weight.
func TestLaneQAuthzClaimVocabulary(t *testing.T) {
	inv := laneQInventory(t, "Bearer "+laneQToken(
		`{"alg":"HS256"}`,
		`{"sub":"6","permission":"write","privilege":"root","member_of":["ops"],"is_super_admin":true,"exp":9999999999}`))
	for _, want := range []string{"permission", "privilege", "member_of", "is_super_admin"} {
		found := false
		for _, got := range inv.AuthzClaims {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("authz claims %v missing %q", inv.AuthzClaims, want)
		}
	}
	if !inv.HasExpiry || inv.Algorithm != "HS256" {
		t.Fatalf("inventory = %+v", inv)
	}
}

// Lane Q: excess base64 padding is malformed; the
// standard alphabet from a non-conforming issuer still
// inventories (own-token slot, JSON gate decides);
// case-variant alg judges worst-first; a quoted
// Authorization value parses like cookie spellings.
func TestLaneQMalformedAndAlphabetSpellings(t *testing.T) {
	good := laneQToken(`{"alg":"RS256"}`, `{"sub":"6","role":"admin","exp":9999999999}`)
	parts := strings.Split(good, ".")
	for _, bad := range []string{
		parts[0] + "====." + parts[1] + ".c2ln",
		parts[0] + "." + parts[1] + "========.c2ln",
	} {
		if _, _, ok := DecodeJWT(bad); ok {
			t.Errorf("excess padding accepted: %q", bad)
		}
	}
	payloadJSON := "{\"sub\":\"\u00fe\u00ff\u00fe\u00ff\",\"role\":\"admin\",\"exp\":9999999999}"
	std := strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(payloadJSON)), "=")
	if !strings.ContainsAny(std, "+/") {
		t.Fatalf("fixture has no standard-alphabet chars: %s", std)
	}
	inv := laneQInventory(t, "Bearer "+parts[0]+"."+std+".c2ln")
	if len(inv.AuthzClaims) != 1 || inv.AuthzClaims[0] != "role" {
		t.Fatalf("standard-alphabet inventory = %+v", inv)
	}
	inv = laneQInventory(t, "Bearer "+laneQToken(
		`{"Alg":"none"}`, `{"sub":"6","exp":9999999999}`))
	if inv.Algorithm != "none" {
		t.Fatalf("case-variant alg recorded %q, want none", inv.Algorithm)
	}
	inv = laneQInventory(t, `"Bearer `+good+`"`)
	if inv.Algorithm != "RS256" {
		t.Fatalf("quoted Authorization inventory = %+v", inv)
	}
	// Deeply nested payload JSON is refused, not a
	// recursion crash.
	deep := laneQToken(`{"alg":"HS256"}`,
		`{"a":`+strings.Repeat("[", 50000)+strings.Repeat("]", 50000)+`}`)
	if _, _, ok := DecodeJWT(deep); ok {
		t.Fatal("deeply nested payload accepted")
	}
	// HS and RS record distinctly (confusion surface).
	hs := laneQInventory(t, "Bearer "+laneQToken(`{"alg":"HS256"}`, `{"sub":"6"}`))
	if hs.Algorithm != "HS256" || inv.Algorithm != "RS256" {
		t.Fatalf("HS/RS algorithms = %q/%q", hs.Algorithm, inv.Algorithm)
	}
}
