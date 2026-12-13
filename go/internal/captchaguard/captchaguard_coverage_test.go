package captchaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Sort order beyond loud-first: method, then template,
// then verdict must break ties deterministically so the
// same recording always renders in the same order.
func TestCoverageSortTieBreakers(t *testing.T) {
	// Same loudness, different methods: GET before POST
	// even when POST is recorded first.
	entries := Analyze([]models.Exchange{
		exchange("POST", "/checkout", "", "<html></html>"),
		exchange("GET", "/login", "", "<html></html>"),
	})
	if len(entries) != 2 || entries[0].Method != "GET" ||
		entries[1].Method != "POST" {
		t.Fatalf("method tie-break entries = %+v", entries)
	}

	// Same loudness and method, different templates:
	// alphabetical by template.
	entries = Analyze([]models.Exchange{
		exchange("GET", "/signup", "", "<html></html>"),
		exchange("GET", "/login", "", "<html></html>"),
	})
	if len(entries) != 2 || entries[0].Template != "/login" ||
		entries[1].Template != "/signup" {
		t.Fatalf("template tie-break entries = %+v", entries)
	}

	// Same loudness, method and template, different
	// verdicts: a token-replay group and a no-captcha
	// group on POST /login. The replay verdict sorts
	// first; the quiet with-captcha group (the two
	// token submissions) trails both loud groups.
	entries = Analyze([]models.Exchange{
		exchange("POST", "/login", "user=alice", "<html></html>"),
		exchange("POST", "/login",
			"g-recaptcha-response=FAKE-TOKEN-TIE1", `{"ok":true}`),
		exchange("POST", "/login",
			"g-recaptcha-response=FAKE-TOKEN-TIE1", `{"ok":true}`),
	})
	if len(entries) != 3 {
		t.Fatalf("verdict tie-break entries = %+v", entries)
	}
	want := []string{
		VerdictTokenReplayedShape,
		VerdictSensitiveNoCaptcha,
		VerdictSensitiveWithCaptcha,
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict {
			t.Fatalf("entries[%d].Verdict = %q, want %q (all %+v)",
				i, entries[i].Verdict, verdict, entries)
		}
	}
	if entries[0].Hits != 2 || entries[1].Hits != 1 ||
		entries[2].Hits != 2 || entries[2].Loud {
		t.Fatalf("verdict tie-break hits = %+v", entries)
	}
}

// Bodies past the scan bound are truncated: a captcha
// marker (or token) that only appears after the bound
// must not change the verdict, and bounded itself must
// cut exactly at the limit.
func TestCoverageBoundedBodyScan(t *testing.T) {
	if got := bounded(strings.Repeat("a", maxBodyScan)); len(got) != maxBodyScan {
		t.Fatalf("bounded at limit len = %d", len(got))
	}
	over := strings.Repeat("a", maxBodyScan+10)
	if got := bounded(over); len(got) != maxBodyScan {
		t.Fatalf("bounded over limit len = %d", len(got))
	}
	if got := bounded("short"); got != "short" {
		t.Fatalf("bounded short = %q", got)
	}

	// Marker beyond the bound in the response: the page
	// is still reported as having no visible captcha.
	padding := strings.Repeat("a", maxBodyScan)
	entries := Analyze([]models.Exchange{
		exchange("GET", "/login", "", padding+"recaptcha"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha {
		t.Fatalf("marker past bound entries = %+v", entries)
	}

	// Token beyond the bound in both request bodies: no
	// replay shape can be claimed from unscanned bytes.
	late := padding + "&g-recaptcha-response=FAKE-TOKEN-LATE"
	entries = Analyze([]models.Exchange{
		exchange("POST", "/login", late, `{"ok":true}`),
		exchange("POST", "/login", late, `{"ok":true}`),
	})
	if _, ok := verdicts(entries)[VerdictTokenReplayedShape]; ok {
		t.Fatalf("token past bound entries = %+v", entries)
	}
}

// A malformed recorded URL must not crash the inventory
// or count as sensitive by path; a password form in the
// body still marks the flow sensitive, templated at "/".
func TestCoverageMalformedAndRootURLs(t *testing.T) {
	for _, raw := range []string{"://bad", "%zz/login", "https://exa mple.test/login"} {
		if pathSensitive(raw) {
			t.Fatalf("pathSensitive(%q) = true, want false", raw)
		}
	}

	malformed := models.Exchange{
		IdentityLabel: "alice", Method: "GET", URL: "://bad",
		Status:       200,
		ResponseBody: `<html><input type="password" name="pw"></html>`,
	}
	entries := Analyze([]models.Exchange{malformed})
	if len(entries) != 1 || entries[0].Verdict != VerdictSensitiveNoCaptcha ||
		entries[0].Template != "/" {
		t.Fatalf("malformed URL password form entries = %+v", entries)
	}

	// Malformed URL with nothing sensitive in the body:
	// no signal at all.
	malformed.ResponseBody = "<html>hello</html>"
	if entries := Analyze([]models.Exchange{malformed}); len(entries) != 0 {
		t.Fatalf("malformed URL plain body entries = %+v", entries)
	}

	// Root path and empty URL both template to "/".
	for _, rawURL := range []string{"https://app.example.test/", ""} {
		root := models.Exchange{
			IdentityLabel: "alice", Method: "GET", URL: rawURL,
			Status:       200,
			ResponseBody: `<html><input type="password" name="pw"></html>`,
		}
		entries := Analyze([]models.Exchange{root})
		if len(entries) != 1 || entries[0].Template != "/" {
			t.Fatalf("URL %q entries = %+v", rawURL, entries)
		}
	}

	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %+v", entries)
	}
}

// Matrix parameters are dropped from templates, a
// segment that is only a matrix parameter disappears,
// and UUID / 24-hex ID segments collapse to {id} so the
// same flow aggregates across object IDs.
func TestCoverageTemplateMatrixAndIDShapes(t *testing.T) {
	cases := map[string]string{
		"https://app.example.test/users/42;jsessionid=abc/login": "/users/{id}/login",
		"https://app.example.test/;jsessionid=abc/login":         "/login",
		"https://app.example.test/;jsessionid=abc":               "/",
		"https://app.example.test/":                              "/",
		// UUID-shaped segment.
		"https://app.example.test/users/123e4567-e89b-12d3-a456-426614174000/login": "/users/{id}/login",
		// 24-char hex (Mongo-ObjectID-shaped), lower and upper.
		"https://app.example.test/orders/0123456789abcdef01234567/checkout": "/orders/{id}/checkout",
		"https://app.example.test/orders/0123456789ABCDEF01234567/checkout": "/orders/{id}/checkout",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}

	// Near-miss ID shapes are not IDs: 36 chars with the
	// dashes in the wrong places, 24 chars with a non-hex
	// letter, 23 hex chars, and the empty segment.
	for _, seg := range []string{
		"123e4567e89b-12d3-a456-42661417400-", // dashes shifted
		"0123456789abcdefg1234567",            // 'g' is not hex
		"0123456789abcdef0123456",             // 23 hex chars
		"",
		"login",
	} {
		if isIDShaped(seg) {
			t.Fatalf("isIDShaped(%q) = true, want false", seg)
		}
	}
	for _, seg := range []string{
		"42",
		"123e4567-e89b-12d3-a456-426614174000",
		"0123456789abcdef01234567",
		"0123456789ABCDEF01234567",
	} {
		if !isIDShaped(seg) {
			t.Fatalf("isIDShaped(%q) = false, want true", seg)
		}
	}

	// End to end: two UUID-scoped login pages aggregate
	// into one entry instead of one entry per object.
	entries := Analyze([]models.Exchange{
		exchange("GET", "/users/123e4567-e89b-12d3-a456-426614174000/login",
			"", "<html></html>"),
		exchange("GET", "/users/123e4567-e89b-12d3-a456-426614174001/login",
			"", "<html></html>"),
	})
	if len(entries) != 1 || entries[0].Template != "/users/{id}/login" ||
		entries[0].Hits != 2 {
		t.Fatalf("UUID aggregation entries = %+v", entries)
	}
}

// Page verdicts only come from served (2xx) responses:
// the boundaries on both sides are excluded, while a
// replayed token is still reported whatever the status.
func TestCoverageStatusBoundaries(t *testing.T) {
	for _, status := range []int{100, 199, 300, 404, 500} {
		ex := exchange("GET", "/login", "", "<html></html>")
		ex.Status = status
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Fatalf("status %d entries = %+v", status, entries)
		}
	}
	for _, status := range []int{200, 201, 299} {
		ex := exchange("GET", "/login", "", "<html></html>")
		ex.Status = status
		entries := Analyze([]models.Exchange{ex})
		if len(entries) != 1 || entries[0].Statuses[0] != status {
			t.Fatalf("status %d entries = %+v", status, entries)
		}
	}

	// Replay pass ignores status: the same token in two
	// failed submissions is still a replay shape.
	failed := exchange("POST", "/login",
		"g-recaptcha-response=FAKE-TOKEN-FAIL", `{"ok":false}`)
	failed.Status = 403
	entries := Analyze([]models.Exchange{failed, failed})
	e, ok := verdicts(entries)[VerdictTokenReplayedShape]
	if !ok || e.Hits != 2 || len(e.Statuses) != 1 || e.Statuses[0] != 403 {
		t.Fatalf("replay on 403 entries = %+v", entries)
	}
}

// Aggregation normalises method case/whitespace and
// collects sorted identities, statuses and replay field
// names across the grouped exchanges.
func TestCoverageAggregationNormalisation(t *testing.T) {
	bob := exchange(" get ", "/login", "", "<html></html>")
	bob.IdentityLabel = "bob"
	bob.Status = 201
	entries := Analyze([]models.Exchange{
		exchange("GET", "/login", "", "<html></html>"),
		bob,
	})
	if len(entries) != 1 || entries[0].Method != "GET" ||
		entries[0].Hits != 2 ||
		strings.Join(entries[0].Identities, ",") != "alice,bob" ||
		len(entries[0].Statuses) != 2 ||
		entries[0].Statuses[0] != 200 || entries[0].Statuses[1] != 201 {
		t.Fatalf("aggregation entries = %+v", entries)
	}

	// The same token value submitted under two different
	// captcha fields is one replay group naming both
	// fields (sorted), never the value itself.
	entries = Analyze([]models.Exchange{
		exchange("POST", "/verify",
			"h-captcha-response=FAKE-TOKEN-DUAL", `{"ok":true}`),
		exchange("POST", "/verify",
			"g-recaptcha-response=FAKE-TOKEN-DUAL", `{"ok":true}`),
	})
	e, ok := verdicts(entries)[VerdictTokenReplayedShape]
	if !ok || e.Hits != 2 ||
		strings.Join(e.Fields, ",") != "g-recaptcha-response,h-captcha-response" {
		t.Fatalf("dual-field replay entries = %+v", entries)
	}
	if d := e.Detail(); strings.Contains(d, "FAKE-TOKEN") ||
		!strings.Contains(d, "g-recaptcha-response, h-captcha-response") {
		t.Fatalf("dual-field detail = %s", d)
	}
}
