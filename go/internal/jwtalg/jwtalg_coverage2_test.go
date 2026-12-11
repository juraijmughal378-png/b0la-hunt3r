package jwtalg

import (
	"net/url"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were onlyRefused's refusal-only
// path, sanitiseHeaderValue's "other" fallback,
// standalone's longer-dotted-string guards,
// segmentCarriesJWT's percent-encoded branch, and
// endpointTemplate's unparseable/host-only branches.
func TestOnlyRefusedDetail(t *testing.T) {
	// An alg=none token seen only on 401/403: the
	// refused verdict's Detail says so.
	tok := token(`{"alg":"none","typ":"JWT"}`, "")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 401, `{"token":"`+tok+`"}`, ""),
		ex("bob", "GET", "https://api.example.test/me", 403, `{"token":"`+tok+`"}`, ""),
	}))
	if e.Verdict != VerdictJWTRefused {
		t.Fatalf("verdict = %s, want %s", e.Verdict, VerdictJWTRefused)
	}
	if !strings.Contains(e.Detail(), "consistent with the token being refused") {
		t.Fatalf("detail = %q", e.Detail())
	}
	if !strings.Contains(e.Detail(), "dangerous header shape is still inventoried") {
		t.Fatalf("detail must note the alg=none shape survives refusal: %q", e.Detail())
	}
	// ... but a 500 in the mix is not "only refused".
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 401, `{"token":"`+tok+`"}`, ""),
		ex("alice", "GET", "https://api.example.test/me", 500, `{"token":"`+tok+`"}`, ""),
	}))
	if strings.Contains(e.Detail(), "consistent with the token being refused") {
		t.Fatalf("500 is not a refusal: %q", e.Detail())
	}
}

func TestSanitiseHeaderValueOther(t *testing.T) {
	// An alg value outside the header alphabet is
	// reduced to "other", never carried.
	tok := token(`{"alg":"HS256!!!","typ":"JWT"}`, "sig")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, `{"token":"`+tok+`"}`, ""),
	}))
	if e.Algorithm != "other" {
		t.Fatalf("algorithm = %q, want other", e.Algorithm)
	}
	assertValueFree(t, e, "HS256!!!")
}

func TestStandaloneRejectsLongerDottedStrings(t *testing.T) {
	// A five-segment JWE must not be inventoried as a
	// JWT: the middle three segments are not standalone.
	tok := token(`{"alg":"HS256","typ":"JWT"}`, "sig")
	jwe := tok + ".extra.segment"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, `{"token":"`+jwe+`"}`, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("JWE-shaped token must not be inventoried: %+v", entries)
	}
	// A token preceded by another segment is not
	// standalone either.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, `{"token":"prefix.`+tok+`"}`, ""),
	})
	if len(entries) != 0 {
		t.Fatalf("prefixed token must not be inventoried: %+v", entries)
	}
	// A trailing sentence period is fine.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/me", 200, `{"token":"`+tok+`."}`, ""),
	})
	if len(entries) != 1 {
		t.Fatalf("token with trailing period must be inventoried: %+v", entries)
	}
}

func TestEndpointTemplateJWTSegmentAndUnparseable(t *testing.T) {
	// A JWT in a path segment folds to {jwt} and the
	// token value never lands in the endpoint.
	tok := token(`{"alg":"HS256","typ":"JWT"}`, "sig")
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/files/"+tok, 200, "", ""),
	}))
	if !strings.Contains(e.Endpoint, "{jwt}") {
		t.Fatalf("endpoint = %q, want {jwt}", e.Endpoint)
	}
	assertValueFree(t, e, tok)
	// Percent-encoded JWT in a segment: the unescaped
	// form is recognised too.
	enc := url.PathEscape(tok)
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/files/"+enc, 200, "", ""),
	}))
	if !strings.Contains(e.Endpoint, "{jwt}") {
		t.Fatalf("encoded endpoint = %q, want {jwt}", e.Endpoint)
	}
	// Unparseable URL templates to "/".
	if got := endpointTemplate("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q, want /", got)
	}
	// Host without a scheme renders "//host/path".
	if got := endpointTemplate("//api.example.test/v1/me"); got != "//api.example.test/v1/me" {
		t.Fatalf("host-only = %q", got)
	}
}

// Coverage hardening, 2026-12-11 extra session (round 2).
// Still open: onlyRefused's empty list, the sort's
// endpoint/type/kid tiebreaks, shapesInExchange's
// percent-decoded URL source, decodeHeader's over-long
// and undecodable segments, and segmentCarriesJWT's
// plain-segment form.
//
// One line stays uncovered by design and is noted here,
// not faked: the sort's final kid-injection tiebreak
// cannot fire through Analyze, because a
// kid-injection-shaped entry always takes the
// KidInjectionShapedServed verdict while a plain one
// takes JWTServed — different ranks, so the tiebreak
// is never reached.
func TestOnlyRefusedEmpty(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatalf("empty status list must not be only-refused")
	}
	if !onlyRefused([]int{401, 403}) {
		t.Fatalf("401+403 must be only-refused")
	}
	if onlyRefused([]int{401, 404}) {
		t.Fatalf("404 is not a refusal here")
	}
}

func TestDecodeHeaderEdges(t *testing.T) {
	if _, ok := decodeHeader(strings.Repeat("A", 9000) + ".payload.sig"); ok {
		t.Fatalf("over-long header segment must be rejected")
	}
	if _, ok := decodeHeader("!!!not-base64.payload.sig"); ok {
		t.Fatalf("undecodable header segment must be rejected")
	}
	if _, ok := decodeHeader(token(`{"alg":"RS256","typ":"JWT"}`, "sig")); !ok {
		t.Fatalf("well-formed header must decode")
	}
}

func TestSegmentCarriesJWTPlain(t *testing.T) {
	if segmentCarriesJWT("plain-segment") {
		t.Fatalf("plain segment must not carry a JWT")
	}
	if segmentCarriesJWT("%zz-not-a-token") {
		t.Fatalf("undecodable segment must not carry a JWT")
	}
}

func TestShapesInExchangeDecodedURL(t *testing.T) {
	tok := token(`{"alg":"RS256","typ":"JWT"}`, "sig")
	encoded := strings.ReplaceAll(tok, ".", "%2E")
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/x?token="+encoded, 200, "", ""),
	})
	if len(entries) != 1 || entries[0].Algorithm != "RS256" {
		t.Fatalf("decoded-URL entries = %+v", entries)
	}
}

func TestAnalyzeSortTiebreaks(t *testing.T) {
	jwt := token(`{"alg":"RS256","typ":"JWT"}`, "sig")
	atjwt := token(`{"alg":"RS256","typ":"at+jwt"}`, "sig")
	kid := token(`{"alg":"RS256","typ":"JWT","kid":"key-1"}`, "sig")
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/v1/z", 200, "", `{"token":"`+jwt+`"}`),
		ex("alice", "GET", "https://api.example.test/v1/a", 200, "", `{"token":"`+atjwt+`"}`),
		ex("alice", "GET", "https://api.example.test/v1/a", 200, "", `{"token":"`+jwt+`"}`),
		ex("alice", "GET", "https://api.example.test/v1/a", 200, "", `{"token":"`+kid+`"}`),
	})
	if len(entries) != 4 {
		t.Fatalf("entries = %d, want 4: %+v", len(entries), entries)
	}
	// All JWTServed (same rank), same method: endpoint,
	// then type, then kid presence.
	if entries[0].Endpoint != "https://api.example.test/v1/a" || entries[0].Type != "JWT" || entries[0].HasKid {
		t.Fatalf("first = %+v", entries[0])
	}
	if entries[1].Endpoint != "https://api.example.test/v1/a" || entries[1].Type != "JWT" || !entries[1].HasKid {
		t.Fatalf("second = %+v", entries[1])
	}
	if entries[2].Endpoint != "https://api.example.test/v1/a" || entries[2].Type != "at+jwt" {
		t.Fatalf("third = %+v", entries[2])
	}
	if entries[3].Endpoint != "https://api.example.test/v1/z" {
		t.Fatalf("fourth = %+v", entries[3])
	}
}

// Round 2, 2026-12-11 extra session. The remaining
// uncovered branches were endpointTemplate's
// hostless return and segmentCarriesJWT's
// percent-decode path. The sort's final
// kid-injection tiebreak stays uncovered by design
// (noted in the file header): a kid-injection-shaped
// entry always takes the KidInjectionShapedServed
// verdict, so the tiebreak is never reached.
func TestEndpointTemplateHostless(t *testing.T) {
	if got := endpointTemplate("/api/users/42"); got != "/api/users/{id}" {
		t.Fatalf("hostless = %q", got)
	}
	if got := endpointTemplate("https://api.example.test/v1/me"); got != "https://api.example.test/v1/me" {
		t.Fatalf("plain = %q", got)
	}
}

func TestSegmentCarriesJWTEncoded(t *testing.T) {
	// A JWT whose first character is percent-encoded
	// does not match candidateRe raw, but does once
	// decoded.
	raw := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsY"
	if segmentCarriesJWT("%65"+raw[1:]) != true {
		t.Fatalf("encoded JWT missed")
	}
	// A percent-encoded non-JWT still does not match.
	if segmentCarriesJWT("%68ello-world") {
		t.Fatalf("encoded plain segment must not carry a JWT")
	}
}
