package jwtalg

import (
	"encoding/base64"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// token crafts an unsigned JWT-shaped string: a real
// base64url header and payload with a caller-chosen
// signature segment ("" for the alg=none shape). Nothing
// here is signed or verified — the package decodes the
// header only.
func token(headerJSON, signatureSegment string) string {
	encode := func(s string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(s))
	}
	return encode(headerJSON) + "." +
		encode(`{"sub":"alice-secret-subject"}`) + "." + signatureSegment
}

func ex(identity, method, url string, status int, requestBody, responseBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   requestBody,
		ResponseBody:  responseBody,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

// assertValueFree fails if any secret survives on the
// entry or in its Detail.
func assertValueFree(t *testing.T, e Entry, secrets ...string) {
	t.Helper()
	rendered := fmt.Sprintf("%+v %s", e, e.Detail())
	for _, secret := range secrets {
		if secret != "" && strings.Contains(rendered, secret) {
			t.Fatalf("entry leaks %q: %s", secret, rendered)
		}
	}
}

func TestAlgNoneServed(t *testing.T) {
	tok := token(`{"alg":"none","typ":"JWT"}`, "")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, `{"token":"`+tok+`"}`, ""),
	}))
	if e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Algorithm != "none" || e.Type != "JWT" || e.HasKid {
		t.Fatalf("entry = %+v", e)
	}
	if e.Method != "GET" || e.Endpoint != "https://api.example.test/me" || e.Hits != 1 {
		t.Fatalf("entry = %+v", e)
	}
	assertValueFree(t, e, tok, "alice-secret-subject")
}

func TestAlgNoneCaseVariantServed(t *testing.T) {
	tok := token(`{"alg":"NoNe","typ":"JWT"}`, "")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
	}))
	if e.Verdict != VerdictAlgNoneServed || e.Algorithm != "none" {
		t.Fatalf("entry = %+v", e)
	}
	assertValueFree(t, e, tok)
}

func TestAlgNoneRefusedIsNotServedVerdict(t *testing.T) {
	tok := token(`{"alg":"none","typ":"JWT"}`, "")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 401, tok, ""),
	}))
	if e.Verdict != VerdictJWTRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !strings.Contains(e.Detail(), "alg=none") {
		t.Fatalf("detail should still name the shape: %s", e.Detail())
	}
	assertValueFree(t, e, tok)
}

func TestKidInjectionShapedServed(t *testing.T) {
	const kid = "../../secret-key.pem"
	const sig = "c2lnbmF0dXJlLXNlY3JldA"
	tok := token(`{"alg":"HS256","typ":"JWT","kid":"`+kid+`"}`, sig)
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
	}))
	if e.Verdict != VerdictKidInjectionShapedServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !e.HasKid || !e.KidInjectionShaped || e.Algorithm != "HS256" {
		t.Fatalf("entry = %+v", e)
	}
	assertValueFree(t, e, tok, sig, kid)
}

func TestKidShapes(t *testing.T) {
	shaped := []string{
		"../keys/prod",
		`..\..\keys\prod`,
		"key' OR '1'='1",
		"x' UNION SELECT secret FROM keys--",
		"union",
		"..%2f..%2fsecret",
	}
	for _, kid := range shaped {
		tok := token(`{"alg":"RS256","kid":`+fmt.Sprintf("%q", kid)+`}`, "c2ln")
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
		}))
		if e.Verdict != VerdictKidInjectionShapedServed || !e.KidInjectionShaped {
			t.Fatalf("kid %q: entry = %+v", kid, e)
		}
		assertValueFree(t, e, tok, kid)
	}
}

func TestOrdinaryKidServedAsPlainJWT(t *testing.T) {
	const kid = "prod-key-2024-01"
	tok := token(`{"alg":"RS256","typ":"at+jwt","kid":"`+kid+`"}`, "c2ln")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, "", `{"access_token":"`+tok+`"}`),
	}))
	if e.Verdict != VerdictJWTServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Algorithm != "RS256" || e.Type != "at+jwt" || !e.HasKid || e.KidInjectionShaped {
		t.Fatalf("entry = %+v", e)
	}
	assertValueFree(t, e, tok, kid)
}

func TestJWTRefused(t *testing.T) {
	tok := token(`{"alg":"HS256","typ":"JWT"}`, "c2ln")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 403, tok, ""),
	}))
	if e.Verdict != VerdictJWTRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.Statuses, []int{403}) {
		t.Fatalf("statuses = %v", e.Statuses)
	}
	assertValueFree(t, e, tok)
}

func TestAlgNoneOutranksKidShape(t *testing.T) {
	const kid = "../secret"
	tok := token(`{"alg":"none","kid":"`+kid+`"}`, "")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, tok, ""),
	}))
	if e.Verdict != VerdictAlgNoneServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !e.KidInjectionShaped {
		t.Fatalf("kid shape must stay visible: %+v", e)
	}
	assertValueFree(t, e, tok, kid)
}

func TestGroupingAcrossIdentitiesAndStatuses(t *testing.T) {
	tok := token(`{"alg":"HS256","typ":"JWT"}`, "c2ln")
	entries := Analyze([]models.Exchange{
		ex("bob", "get", "https://api.example.test/users/42?token="+tok, 200, "", ""),
		ex("alice", "GET", "https://api.example.test/users/7", 200, tok, ""),
		ex("alice", "GET", "https://api.example.test/users/7", 401, tok, ""),
	})
	e := only(t, entries)
	if e.Endpoint != "https://api.example.test/users/{id}" || e.Method != "GET" {
		t.Fatalf("entry = %+v", e)
	}
	if e.Hits != 3 {
		t.Fatalf("hits = %d", e.Hits)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v", e.Identities)
	}
	if !reflect.DeepEqual(e.Statuses, []int{200, 401}) {
		t.Fatalf("statuses = %v", e.Statuses)
	}
	// One serve in the group is enough for jwt_served,
	// even beside a refusal.
	if e.Verdict != VerdictJWTServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	assertValueFree(t, e, tok)
}

func TestSameTokenInURLAndBodyCountsOneHit(t *testing.T) {
	tok := token(`{"alg":"HS256"}`, "c2ln")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/login?next=/me&token="+tok, 200, tok, tok),
	}))
	if e.Hits != 1 {
		t.Fatalf("hits = %d", e.Hits)
	}
	if e.Endpoint != "https://api.example.test/login" {
		t.Fatalf("endpoint leaks query: %s", e.Endpoint)
	}
	assertValueFree(t, e, tok)
}

func TestTokenInPathSegmentRedacted(t *testing.T) {
	tok := token(`{"alg":"HS256"}`, "c2ln")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/reset/"+tok, 200, "", ""),
	}))
	if e.Endpoint != "https://api.example.test/reset/{jwt}" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	assertValueFree(t, e, tok)
}

func TestMethodAndAlgorithmSplitGroups(t *testing.T) {
	hs := token(`{"alg":"HS256"}`, "c2ln")
	rs := token(`{"alg":"RS256"}`, "c2ln")
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, hs, ""),
		ex("alice", "POST", "https://api.example.test/me", 200, hs, ""),
		ex("alice", "GET", "https://api.example.test/me", 200, rs, ""),
	})
	if len(entries) != 3 {
		t.Fatalf("want 3 entries, got %+v", entries)
	}
}

func TestVerdictSortOrder(t *testing.T) {
	none := token(`{"alg":"none"}`, "")
	kid := token(`{"alg":"HS256","kid":"../secret"}`, "c2ln")
	plain := token(`{"alg":"HS256"}`, "c2ln")
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/refused", 401, plain, ""),
		ex("alice", "GET", "https://api.example.test/served", 200, plain, ""),
		ex("alice", "GET", "https://api.example.test/kid", 200, kid, ""),
		ex("alice", "GET", "https://api.example.test/none", 200, none, ""),
	})
	want := []string{
		VerdictAlgNoneServed,
		VerdictKidInjectionShapedServed,
		VerdictJWTServed,
		VerdictJWTRefused,
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict {
			t.Fatalf("entries[%d].Verdict = %s, want %s", i, entries[i].Verdict, verdict)
		}
	}
}

func TestEmpty(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, `{"hello":"world"}`, ""),
	}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNonJWTDottedStringsIgnored(t *testing.T) {
	noAlg := token(`{"typ":"JWT"}`, "c2ln")
	bodies := []string{
		"version 1.2.3 released",
		"see aaa.bbb.ccc for details",
		"host api.example.test is up",
		"two segments only: abcdefgh.abcdefgh",
		"not json header: aGVsbG8gd29ybGQ.cGF5bG9hZA.c2ln",
		"header without alg: " + noAlg,
		// Five-segment JWE shape: not a JWT, even though
		// its header carries an alg.
		token(`{"alg":"RSA-OAEP","enc":"A256GCM"}`, "aXY") + ".Y2lwaGVy.dGFn",
	}
	for _, body := range bodies {
		if entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://api.example.test/me", 200, body, ""),
		}); len(entries) != 0 {
			t.Fatalf("body %q inventoried: %+v", body, entries)
		}
	}
}

func TestDetailValueFreeAcrossVerdicts(t *testing.T) {
	const kid = "x' UNION SELECT secret--"
	const sig = "c2lnbmF0dXJlLXNlY3JldA"
	tokens := []string{
		token(`{"alg":"none"}`, ""),
		token(`{"alg":"HS256","kid":`+fmt.Sprintf("%q", kid)+`}`, sig),
		token(`{"alg":"ES256","kid":"ordinary-key"}`, sig),
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/a", 200, tokens[0], ""),
		ex("alice", "GET", "https://api.example.test/b", 200, tokens[1], ""),
		ex("alice", "GET", "https://api.example.test/c", 401, tokens[2], ""),
	})
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		assertValueFree(t, e, append(tokens, kid, sig, "alice-secret-subject")...)
		if e.Detail() == "" {
			t.Fatalf("empty detail for %+v", e)
		}
	}
}
