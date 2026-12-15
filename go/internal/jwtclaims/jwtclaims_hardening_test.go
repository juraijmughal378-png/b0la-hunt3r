package jwtclaims

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening sweep, 2026-12-15. These tests encode the
// correct behaviour for adversarial spellings; a failure
// here pins a production bug, it is not a test to weaken.

func hardeningIdentity(label, rawToken string) models.Identity {
	return models.Identity{
		Label:       label,
		AuthHeaders: map[string]string{"Authorization": "Bearer " + rawToken},
	}
}

func hardeningInventory(t *testing.T, payload, header map[string]any) *models.JwtClaimInventory {
	t.Helper()
	inv := InventoryForIdentity(hardeningIdentity("alice", token(payload, header)))
	if inv == nil {
		t.Fatal("inventory nil for a well-formed token")
	}
	return inv
}

func hardeningRawToken(headerJSON, payloadJSON string) string {
	enc := func(s string) string {
		return strings.TrimRight(base64.URLEncoding.EncodeToString([]byte(s)), "=")
	}
	return enc(headerJSON) + "." + enc(payloadJSON) + ".sig"
}

func TestHardeningAuthHeaderSpellings(t *testing.T) {
	raw := token(map[string]any{"sub": "6", "exp": 1}, nil)
	cases := []map[string]string{
		{"authorization": "Bearer " + raw},
		{"AUTHORIZATION": "Bearer " + raw},
		{"Authorization": "bearer " + raw},
		{"Authorization": "BEARER " + raw},
		{"Authorization": "Bearer  " + raw},
		{"Authorization": " Bearer " + raw + " "},
		{" Authorization ": "Bearer " + raw},
	}
	for _, headers := range cases {
		inv := InventoryForIdentity(models.Identity{Label: "alice", AuthHeaders: headers})
		if inv == nil {
			t.Errorf("headers %v: inventory nil, want parsed", headers)
		}
	}
}

func TestHardeningTokenSourceFallback(t *testing.T) {
	raw := token(map[string]any{"sub": "6", "exp": 1}, nil)
	// A junk/empty Authorization header must not shadow a
	// valid token cookie.
	for _, auth := range []string{"Bearer junk", "Bearer ", "Basic abc"} {
		inv := InventoryForIdentity(models.Identity{
			Label:       "alice",
			AuthHeaders: map[string]string{"Authorization": auth},
			Cookies:     map[string]string{"token": raw},
		})
		if inv == nil {
			t.Errorf("auth %q + valid cookie: inventory nil", auth)
		}
	}
	// Common token cookie names and spellings.
	for _, cookies := range []map[string]string{
		{"access_token": raw},
		{"accessToken": raw},
		{"jwt": raw},
		{"auth_token": raw},
		{"token": "Bearer " + raw},
		{"token": `"` + raw + `"`},
	} {
		inv := InventoryForIdentity(models.Identity{Label: "alice", Cookies: cookies})
		if inv == nil {
			t.Errorf("cookies %v: inventory nil, want parsed", cookies)
		}
	}
}

func TestHardeningAlgNormalisationAndLeak(t *testing.T) {
	// none-variants normalise like the jwtalg module.
	for _, alg := range []string{"none", "None", "NONE", "nOnE", " none "} {
		inv := hardeningInventory(t,
			map[string]any{"sub": "6"},
			map[string]any{"alg": alg})
		if inv.Algorithm != "none" {
			t.Errorf("alg %q recorded as %q, want none", alg, inv.Algorithm)
		}
	}
	// A non-string or unknown alg is not recorded verbatim:
	// its value can carry secret material or control
	// characters into the inventory.
	const secret = "s3cr3t-alg-value-do-not-print"
	for _, alg := range []any{
		map[string]any{"k": secret},
		[]any{secret},
		secret,
		"HS256\n# forged",
		true,
		nil,
		256,
	} {
		inv := hardeningInventory(t,
			map[string]any{"sub": "6"},
			map[string]any{"alg": alg})
		if strings.Contains(inv.Algorithm, secret) ||
			strings.ContainsAny(inv.Algorithm, "\n\r#") {
			t.Errorf("alg %v leaked into Algorithm %q", alg, inv.Algorithm)
		}
		if inv.Algorithm != "other" {
			t.Errorf("alg %v recorded as %q, want other", alg, inv.Algorithm)
		}
	}
}

func TestHardeningExpiryMustBeNumericDate(t *testing.T) {
	// exp present but not a positive NumericDate is not an
	// expiry: the token effectively never expires.
	for _, exp := range []any{nil, "9999999999", true, map[string]any{}, []any{1}, 0, -1, -9999999999} {
		inv := hardeningInventory(t, map[string]any{"sub": "6", "exp": exp}, nil)
		if inv.HasExpiry {
			t.Errorf("exp %v (%T): HasExpiry true, want false", exp, exp)
		}
	}
	for _, exp := range []any{1, 9999999999, 1893456000.5} {
		inv := hardeningInventory(t, map[string]any{"sub": "6", "exp": exp}, nil)
		if !inv.HasExpiry {
			t.Errorf("exp %v: HasExpiry false, want true", exp)
		}
	}
	// A nested exp is not the token expiry.
	inv := hardeningInventory(t,
		map[string]any{"sub": "6", "data": map[string]any{"exp": 9999999999}}, nil)
	if inv.HasExpiry {
		t.Error("nested data.exp counted as token expiry")
	}
}

func TestHardeningHugeNumbersDoNotKillToken(t *testing.T) {
	// A claim value beyond float64 range (1e999) must not
	// make the whole token unparseable: names/types are
	// still inventoried.
	raw := hardeningRawToken(`{"alg":"HS256"}`,
		`{"sub":"6","exp":1e999,"iat":-1e999,"nbf":123.5,"role":"user"}`)
	inv := InventoryForIdentity(hardeningIdentity("alice", raw))
	if inv == nil {
		t.Fatal("inventory nil for token with 1e999 claims")
	}
	if !inv.HasExpiry {
		t.Error("exp 1e999: HasExpiry false, want true")
	}
	if !reflect.DeepEqual(inv.AuthzClaims, []string{"role"}) {
		t.Errorf("authz = %v, want [role]", inv.AuthzClaims)
	}
}

func TestHardeningClaimNameLeakAndInjection(t *testing.T) {
	// Claim names are recorded, so a name that is itself
	// secret-shaped or carries control characters must not
	// land verbatim in the inventory.
	const secret = "s3cr3t-claim-name-do-not-print"
	inv := hardeningInventory(t, map[string]any{
		"sub":                "6",
		secret:               1,
		"alice@example.test": 2,
		"role\n# forged":     "x",
		"data":               map[string]any{secret: 3},
	}, nil)
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) ||
		strings.Contains(string(raw), "alice@example.test") ||
		strings.Contains(string(raw), "\n# forged") {
		t.Fatalf("claim name leaked into inventory: %s", raw)
	}
}

func TestHardeningAuthzAndIDClaimSpellings(t *testing.T) {
	inv := hardeningInventory(t, map[string]any{
		"Role": "user", "TENANT_ID": "t1", "IsAdmin": true,
		"tenant-id": "t2", "is-admin": false,
		"authorities": []any{"read"}, "access_level": 3,
		"org_id": "o1", "account_type": "pro",
		"UserID": "6", "subject": "6", "account_id": "a1",
		"preferred_username": "alice", "oid": "o2",
	}, nil)
	for _, want := range []string{
		"Role", "TENANT_ID", "IsAdmin", "tenant-id", "is-admin",
		"authorities", "access_level", "org_id", "account_type",
	} {
		found := false
		for _, got := range inv.AuthzClaims {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("authz %v missing %q", inv.AuthzClaims, want)
		}
	}
	for _, want := range []string{"UserID", "subject", "account_id", "preferred_username", "oid"} {
		found := false
		for _, got := range inv.IDClaims {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Errorf("id claims %v missing %q", inv.IDClaims, want)
		}
	}
}

func TestHardeningNestedArrayAndDeepClaims(t *testing.T) {
	// Authorisation weight inside an array of objects, and
	// nested deeper than the old expansion cap, is still
	// inventoried.
	inv := hardeningInventory(t, map[string]any{
		"data": []any{map[string]any{"role": "admin", "id": 7}},
		"a": map[string]any{"b": map[string]any{"c": map[string]any{
			"d": map[string]any{"e": map[string]any{"tenant_id": "t1"}},
		}}},
	}, nil)
	joined := strings.Join(inv.AuthzClaims, ",")
	if !strings.Contains(joined, "role") {
		t.Errorf("authz %v missing array-nested role", inv.AuthzClaims)
	}
	if !strings.Contains(joined, "tenant_id") {
		t.Errorf("authz %v missing deep tenant_id", inv.AuthzClaims)
	}
	if !strings.Contains(strings.Join(inv.IDClaims, ","), "id") {
		t.Errorf("id claims %v missing array-nested id", inv.IDClaims)
	}
}

func TestHardeningDottedClaimNameAmbiguity(t *testing.T) {
	// {"data.role": ...} and {"data":{"role": ...}} must
	// not collapse into duplicate identical paths.
	inv := hardeningInventory(t, map[string]any{
		"data.role": "flat",
		"data":      map[string]any{"role": "nested"},
	}, nil)
	seen := map[string]int{}
	for _, entry := range inv.Claims {
		seen[entry.Path]++
	}
	for path, n := range seen {
		if n > 1 {
			t.Errorf("claim path %q recorded %d times: %+v", path, n, inv.Claims)
		}
	}
	authzSeen := map[string]int{}
	for _, name := range inv.AuthzClaims {
		authzSeen[name]++
	}
	for name, n := range authzSeen {
		if n > 1 {
			t.Errorf("authz claim %q recorded %d times: %v", name, n, inv.AuthzClaims)
		}
	}
}

func TestHardeningIdentityLabelNormalisation(t *testing.T) {
	raw := token(map[string]any{"sub": "6"}, nil)
	inv := InventoryForIdentity(hardeningIdentity(" alice ", raw))
	if inv == nil || inv.IdentityLabel != "alice" {
		t.Fatalf("label = %+v, want alice", inv)
	}
	// " alice " and "alice" are one identity in comparison:
	// the differing scope must be seen, not merged away.
	a := InventoryForIdentity(hardeningIdentity(" alice ",
		token(map[string]any{"sub": "6", "role": "user"}, nil)))
	b := InventoryForIdentity(hardeningIdentity("alice",
		token(map[string]any{"sub": "6", "role": "user", "scope": "all"}, nil)))
	cmp := CompareInventories([]models.JwtClaimInventory{*a, *b})
	if !reflect.DeepEqual(cmp.DifferingClaims, []string{"scope"}) {
		t.Errorf("differing = %v, want [scope]", cmp.DifferingClaims)
	}
	if !reflect.DeepEqual(cmp.NoExpiry, []string{"alice"}) {
		t.Errorf("noExpiry = %v, want [alice] once", cmp.NoExpiry)
	}
}

func TestHardeningCompareDuplicateLabels(t *testing.T) {
	// Two inventories under one label with different claim
	// sets: comparison must not silently drop one.
	a := models.JwtClaimInventory{IdentityLabel: "alice", HasExpiry: true,
		Claims: []models.CoreProjectionPair{{Path: "role", Value: "string"}}}
	b := models.JwtClaimInventory{IdentityLabel: "alice", HasExpiry: true,
		Claims: []models.CoreProjectionPair{
			{Path: "role", Value: "string"}, {Path: "scope", Value: "string"}}}
	cmp := CompareInventories([]models.JwtClaimInventory{a, b})
	if !reflect.DeepEqual(cmp.DifferingClaims, []string{"scope"}) {
		t.Errorf("differing = %v, want [scope]", cmp.DifferingClaims)
	}
}

func TestHardeningCompareNonStringClaimValue(t *testing.T) {
	// A hand-built inventory whose claim value is not a
	// string must not panic the comparison.
	a := models.JwtClaimInventory{IdentityLabel: "alice", HasExpiry: true,
		Claims: []models.CoreProjectionPair{{Path: "exp", Value: 123}}}
	b := models.JwtClaimInventory{IdentityLabel: "bob", HasExpiry: true,
		Claims: []models.CoreProjectionPair{{Path: "exp", Value: "number"}}}
	cmp := CompareInventories([]models.JwtClaimInventory{a, b})
	if !reflect.DeepEqual(cmp.DifferingClaims, []string{"exp"}) {
		t.Errorf("differing = %v, want [exp]", cmp.DifferingClaims)
	}
}

func TestHardeningSignatureSegmentShape(t *testing.T) {
	// The signature segment is never verified, but a token
	// whose third segment is not base64url at all is not a
	// JWT shape and must not inventory.
	good := token(map[string]any{"sub": "6"}, nil)
	parts := strings.Split(good, ".")
	for _, sig := range []string{"!!!", "a b", "sig\n# forged"} {
		raw := parts[0] + "." + parts[1] + "." + sig
		if _, _, ok := DecodeJWT(raw); ok {
			t.Errorf("DecodeJWT with signature %q succeeded", sig)
		}
	}
	// Empty signature (alg=none shape) still decodes: the
	// inventory is passive and must see unsigned tokens.
	if _, _, ok := DecodeJWT(parts[0] + "." + parts[1] + "."); !ok {
		t.Error("empty-signature token rejected")
	}
}

func TestHardeningDeterminismAndImmutability(t *testing.T) {
	payload := map[string]any{
		"sub": "6", "role": "user", "exp": 1,
		"data":   map[string]any{"tenant_id": "t1", "id": 7},
		"groups": []any{"a", "b"},
		"scope":  "read write",
	}
	identity := hardeningIdentity("alice", token(payload, nil))
	before := fmt.Sprintf("%+v|%+v", identity.AuthHeaders, identity.Cookies)
	first := InventoryForIdentity(identity)
	if first == nil {
		t.Fatal("inventory nil")
	}
	for i := 0; i < 20; i++ {
		got := InventoryForIdentity(identity)
		if !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d differs: %+v vs %+v", i, first, got)
		}
	}
	if after := fmt.Sprintf("%+v|%+v", identity.AuthHeaders, identity.Cookies); after != before {
		t.Errorf("identity mutated: %s -> %s", before, after)
	}
	// Mutating a returned inventory must not affect the next.
	first.Claims[0].Path = "tampered"
	first.AuthzClaims = append(first.AuthzClaims, "tampered")
	again := InventoryForIdentity(identity)
	for _, entry := range again.Claims {
		if entry.Path == "tampered" {
			t.Fatal("returned inventory aliases internal state")
		}
	}
	// Comparison input is not mutated and is deterministic.
	invs := []models.JwtClaimInventory{*again, *again}
	snapshot := fmt.Sprintf("%+v", invs)
	want := CompareInventories(invs)
	for i := 0; i < 20; i++ {
		if got := CompareInventories(invs); !reflect.DeepEqual(want, got) {
			t.Fatalf("comparison run %d differs", i)
		}
	}
	if fmt.Sprintf("%+v", invs) != snapshot {
		t.Error("comparison mutated its input")
	}
}

func TestHardeningClaimValuesNeverLeak(t *testing.T) {
	const secret = "s3cr3t-claim-value-do-not-print"
	inv := hardeningInventory(t, map[string]any{
		"sub": secret, "email": secret + "@example.test",
		"role": secret, "password": secret, "api_key": secret,
		"exp": 9999999999, "iat": 1, "nbf": 2,
		"data":   map[string]any{"tenant_id": secret, "note": secret},
		"groups": []any{secret},
		"nested": []any{map[string]any{"scope": secret}},
	}, map[string]any{"alg": "HS256", "kid": secret, "jku": "https://" + secret})
	raw, err := json.Marshal(inv)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) {
		t.Fatalf("claim/header value leaked: %s", raw)
	}
	// exp/iat/nbf inventoried by name and type only.
	claims := map[string]string{}
	for _, entry := range inv.Claims {
		claims[entry.Path] = entry.Value.(string)
	}
	for _, name := range []string{"exp", "iat", "nbf"} {
		if claims[name] != "number" {
			t.Errorf("claim %s type = %q, want number", name, claims[name])
		}
	}
}
