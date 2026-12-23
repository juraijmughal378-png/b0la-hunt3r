package headerpolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-23 adversarial review, Lane X. Each test pins
// a bug found by probing, plus the neighbouring correct
// behaviour that must not move.

// A CSP whose recorded shape sets no frame-ancestors
// does not protect framing (frame-ancestors has no
// default-src fallback); presence alone used to
// suppress the frame verdict. Duplicate policies
// intersect, so one policy setting frame-ancestors —
// or one with no recorded shape — still suppresses,
// and a report-only policy never does.
func TestReview23CSPFrameAncestorsShape(t *testing.T) {
	base := []models.HeaderRecord{
		hdr("strict-transport-security", "max-age=31536000"),
		hdr("x-content-type-options", "nosniff"),
		hdr("referrer-policy", "strict-origin"),
		hdr("permissions-policy", "camera=()"),
	}
	csp := func(shape *models.CSPShape) models.HeaderRecord {
		return models.HeaderRecord{Name: "content-security-policy",
			Present: true, CSP: shape}
	}
	noFA := &models.CSPShape{DefaultSrcSet: true}
	withFA := &models.CSPShape{FrameAncestorsSet: true}

	resp := append(append([]models.HeaderRecord{}, base...), csp(noFA))
	ex := captured(resp)
	if got := verdictSet(Analyze([]models.Exchange{ex})); !got[VerdictFrameMissing] {
		t.Fatalf("CSP without frame-ancestors suppressed frame verdict: %v", got)
	}
	if cov := CoverageOf([]models.Exchange{ex}); cov.FrameCSPOnly != 0 {
		t.Fatalf("judgeable CSP counted FrameCSPOnly: %+v", cov)
	}
	// Weak XFO beside a no-frame-ancestors CSP is weak.
	resp = append(append([]models.HeaderRecord{}, base...),
		hdr("x-frame-options", "ALLOWALL"), csp(noFA))
	if got := verdictSet(Analyze([]models.Exchange{captured(resp)})); !got[VerdictFrameWeak] {
		t.Fatalf("weak XFO + CSP without frame-ancestors: %v", got)
	}
	// Duplicate policies intersect: one setting
	// frame-ancestors suppresses, and counts coverage.
	resp = append(append([]models.HeaderRecord{}, base...), csp(noFA), csp(withFA))
	ex = captured(resp)
	if got := verdictSet(Analyze([]models.Exchange{ex})); got[VerdictFrameMissing] {
		t.Fatalf("intersecting frame-ancestors policy ignored: %v", got)
	}
	if cov := CoverageOf([]models.Exchange{ex}); cov.FrameCSPOnly != 1 {
		t.Fatalf("FrameCSPOnly = %+v, want 1", cov)
	}
	// A policy with no recorded shape might set it.
	resp = append(append([]models.HeaderRecord{}, base...), csp(noFA), csp(nil))
	if got := verdictSet(Analyze([]models.Exchange{captured(resp)})); got[VerdictFrameMissing] {
		t.Fatalf("shapeless CSP policy ignored: %v", got)
	}
	// Report-only enforces nothing.
	resp = append(append([]models.HeaderRecord{}, base...),
		models.HeaderRecord{Name: "content-security-policy-report-only",
			Present: true, CSP: withFA})
	if got := verdictSet(Analyze([]models.Exchange{captured(resp)})); !got[VerdictFrameMissing] {
		t.Fatalf("report-only CSP suppressed frame verdict: %v", got)
	}
	// Strong XFO stays quiet whatever the CSP shape.
	resp = append(append([]models.HeaderRecord{}, base...),
		hdr("x-frame-options", "DENY"), csp(noFA))
	if got := Analyze([]models.Exchange{captured(resp)}); len(got) != 0 {
		t.Fatalf("strong XFO claimed: %v", verdicts(got))
	}
}

// The scheme is part of the origin: a credentialed http
// origin trusted by the https service on the same host
// (or the reverse) is a cross-origin trust. ws/wss name
// the http/https page origin and stay same-origin.
func TestReview23SchemeDifferentExternalOrigin(t *testing.T) {
	mk := func(url, origin string) models.Exchange {
		return exchange("GET", url, 200,
			[]models.HeaderRecord{hdr("origin", origin)},
			[]models.HeaderRecord{
				hdr("access-control-allow-origin", origin),
				hdr("access-control-allow-credentials", "true"),
			})
	}
	for _, c := range []struct{ url, origin string }{
		{"https://api.example.test/a", "http://api.example.test"},
		{"http://api.example.test/a", "https://api.example.test"},
	} {
		if got := verdictSet(Analyze([]models.Exchange{mk(c.url, c.origin)})); !got[VerdictCORSCredentialedExt] {
			t.Fatalf("origin %q vs %q not external: %v", c.origin, c.url, got)
		}
	}
	for _, c := range []struct{ url, origin string }{
		{"https://api.example.test/a", "https://api.example.test"},
		{"wss://api.example.test/a", "https://api.example.test"},
		{"ws://api.example.test/a", "http://api.example.test"},
	} {
		if got := verdictSet(Analyze([]models.Exchange{mk(c.url, c.origin)})); got[VerdictCORSCredentialedExt] {
			t.Fatalf("origin %q vs %q judged external: %v", c.origin, c.url, got)
		}
	}
}

// Duplicate ACAO/ACAC records combine into a field value
// a browser's CORS check rejects; judging the first
// record claimed an allowance that never took effect and
// flipped with record order. Single records still judge.
func TestReview23DuplicateCORSHeaders(t *testing.T) {
	mk := func(resp []models.HeaderRecord) models.Exchange {
		return exchange("GET", "https://api.example.test/a", 200,
			[]models.HeaderRecord{hdr("origin", "https://evil.example.test")}, resp)
	}
	acao := "access-control-allow-origin"
	acac := "access-control-allow-credentials"
	dups := [][]models.HeaderRecord{
		{hdr(acao, "https://evil.example.test"), hdr(acao, "https://other.example.test"), hdr(acac, "true")},
		{hdr(acao, "*"), hdr(acac, "true"), hdr(acac, "false")},
		{hdr(acao, "*"), hdr(acac, "false"), hdr(acac, "true")},
		{hdr(acao, "*"), {Name: acao, Present: true}, hdr(acac, "true")},
	}
	for i, resp := range dups {
		got := verdictSet(Analyze([]models.Exchange{mk(resp)}))
		if got[VerdictCORSWildcardCreds] || got[VerdictCORSCredentialedExt] {
			t.Fatalf("duplicate case %d claimed: %v", i, got)
		}
	}
	single := []models.HeaderRecord{hdr(acao, "*"), hdr(acac, "true")}
	if got := verdictSet(Analyze([]models.Exchange{mk(single)})); !got[VerdictCORSWildcardCreds] {
		t.Fatalf("single wildcard+credentials missed: %v", got)
	}
}

// A quoted HSTS max-age is not a valid delta-seconds and
// browsers ignore the directive; it must not earn a
// strong verdict. The unquoted form stays strong.
func TestReview23HSTSQuotedMaxAge(t *testing.T) {
	resp := append([]models.HeaderRecord{
		hdr("strict-transport-security", `max-age="31536000"`)},
		strongHardening[1:]...)
	if got := verdictSet(Analyze([]models.Exchange{captured(resp)})); !got[VerdictHSTSWeak] {
		t.Fatalf("quoted max-age judged strong: %v", got)
	}
	resp = append([]models.HeaderRecord{
		hdr("strict-transport-security", "max-age=31536000")},
		strongHardening[1:]...)
	if got := verdictSet(Analyze([]models.Exchange{captured(resp)})); got[VerdictHSTSWeak] {
		t.Fatalf("unquoted max-age judged weak: %v", got)
	}
}

// no-store takes no argument: a qualified spelling does
// not suppress the public-cache verdict. The unqualified
// form still does, including beside a qualified twin.
func TestReview23QualifiedNoStore(t *testing.T) {
	for _, cc := range []string{`public, no-store="x"`, "public, no-store=1"} {
		got := Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test/a", 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", cc)})})
		if !verdictSet(got)[VerdictPrivatePublicCache] {
			t.Fatalf("cache-control %q suppressed: %v", cc, verdicts(got))
		}
	}
	for _, cc := range []string{"public, no-store", `public, no-store, no-store="x"`} {
		got := Analyze([]models.Exchange{
			exchange("GET", "https://api.example.test/a", 200, authReq,
				[]models.HeaderRecord{hdr("cache-control", cc)})})
		if len(got) != 0 {
			t.Fatalf("cache-control %q claimed: %v", cc, verdicts(got))
		}
	}
}

// A padded or tab-spliced recorded URL is the same
// endpoint a browser navigates to: the HSTS verdict and
// the endpoint template must survive it.
func TestReview23PaddedURL(t *testing.T) {
	for _, raw := range []string{
		" https://api.example.test/account ",
		"https://api.exa\tmple.test/account",
	} {
		ex := rawExchange("GET", raw, 200, nil,
			[]models.HeaderRecord{hdr("content-type", "text/html")})
		got := Analyze([]models.Exchange{ex})
		if !verdictSet(got)[VerdictHSTSMissing] {
			t.Fatalf("url %q lost HSTS verdict: %v", raw, verdicts(got))
		}
		if len(got) == 0 || got[0].Endpoint != "/account" {
			t.Fatalf("url %q endpoint = %+v", raw, got)
		}
	}
}

// Credential-pair segments and labels (camelCase *key
// compounds, short values) and dotless email shapes must
// not print in the endpoint, identities or Detail.
// Ordinary words ending in "key" stay route structure.
func TestReview23CredentialPairRedaction(t *testing.T) {
	ex := rawExchange("GET",
		"https://api.example.test/sessionKey=huntersecret/alice@intranet/monkey=banana",
		200, nil, []models.HeaderRecord{hdr("content-type", "text/html")})
	ex.IdentityLabel = "sessionKey=huntersecret"
	got := Analyze([]models.Exchange{ex})
	if len(got) == 0 {
		t.Fatal("hardening verdicts missing")
	}
	for _, e := range got {
		joined := e.Endpoint + e.Detail() + strings.Join(e.Identities, ",")
		if strings.Contains(joined, "huntersecret") ||
			strings.Contains(joined, "alice@intranet") {
			t.Fatalf("credential/email leakage: %q", joined)
		}
		if !strings.Contains(e.Endpoint, "monkey=banana") {
			t.Fatalf("ordinary segment redacted: %q", e.Endpoint)
		}
	}
	hand := Entry{Verdict: VerdictHSTSMissing, Method: "GET",
		Endpoint: "/encryptionKey=abc123/alice@intranet"}
	if strings.Contains(hand.Detail(), "abc123") ||
		strings.Contains(hand.Detail(), "alice@intranet") {
		t.Fatalf("hand-built detail leakage: %q", hand.Detail())
	}
}
