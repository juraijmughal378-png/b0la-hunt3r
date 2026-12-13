package cspguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage-hardening tests for branches the original suite
// did not reach: status gating, header merging/precedence,
// meta-tag malformations, body truncation, aggregation and
// ordering, and template/ID-shape edges.

func covExchange(method, rawURL string, status int, identity string,
	headers []models.HeaderRecord, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity, Method: method, Status: status,
		URL: rawURL, ResponseBody: body, ResponseHeaders: headers,
	}
}

func covHTMLHeaders(extra ...models.HeaderRecord) []models.HeaderRecord {
	return append([]models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "text/html; charset=utf-8"},
	}, extra...)
}

func covCSPHeader(name, policy string) models.HeaderRecord {
	shape := models.ParseCSPShape(policy)
	return models.HeaderRecord{Name: name, Present: true, CSP: &shape}
}

func TestCoverageNon2xxSkippedAndBoundariesKept(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 301, 404, 500} {
		exchanges = append(exchanges, covExchange("GET",
			"https://app.example.test/dashboard", status, "alice",
			covHTMLHeaders(), "<html></html>"))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx HTML judged: %+v", entries)
	}

	entries := Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/dashboard", 200, "alice",
			covHTMLHeaders(), "<html></html>"),
		covExchange("GET", "https://app.example.test/dashboard", 299, "alice",
			covHTMLHeaders(), "<html></html>"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML ||
		entries[0].Hits != 2 || !reflect.DeepEqual(entries[0].Statuses, []int{200, 299}) {
		t.Fatalf("2xx boundary entries = %+v", entries)
	}
}

func TestCoverageEmptyInputAndNilVsEmptyHeaders(t *testing.T) {
	for _, in := range [][]models.Exchange{nil, {}} {
		entries := Analyze(in)
		if entries == nil || len(entries) != 0 {
			t.Fatalf("Analyze(%v) = %+v, want empty non-nil", in, entries)
		}
	}

	// Headers captured but empty: absence is known, so a
	// missing policy on HTML is loud — unlike nil headers
	// (not captured), which is merely unjudgeable.
	entries := Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			[]models.HeaderRecord{}, "<html></html>"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML || !entries[0].Loud {
		t.Fatalf("empty-headers entries = %+v", entries)
	}

	// Nil headers with a non-HTML body: nothing to judge,
	// not even the unjudgeable blind-spot signal.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/api", 200, "alice",
			nil, `{"ok":true}`),
	})
	if len(entries) != 0 {
		t.Fatalf("nil-headers JSON entries = %+v", entries)
	}

	// Nil headers, HTML sniffed from the doctype alone.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			nil, "<!DOCTYPE HTML><body>hi</body>"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictUnjudgeable {
		t.Fatalf("doctype entries = %+v", entries)
	}
}

func TestCoverageAbsentHeadersIgnoredAndNamesCaseInsensitive(t *testing.T) {
	unsafe := models.ParseCSPShape("script-src 'unsafe-inline'")
	entries := Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(
				models.HeaderRecord{Name: "content-security-policy", Present: false, CSP: &unsafe},
				models.HeaderRecord{Name: "content-security-policy-report-only", Present: false},
			), "<html></html>"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
		t.Fatalf("absent CSP headers counted as present: %+v", entries)
	}

	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(covCSPHeader("Content-Security-Policy",
				"script-src 'unsafe-inline'")), "<html></html>"),
	})
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
		t.Fatalf("mixed-case CSP header name missed: %+v", entries)
	}

	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(models.HeaderRecord{
				Name: "CONTENT-SECURITY-POLICY-REPORT-ONLY", Present: true,
			}), "<html></html>"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictReportOnlyOnly {
		t.Fatalf("upper-case report-only header missed: %+v", entries)
	}
}

func TestCoverageContentTypeDecidesHTML(t *testing.T) {
	// Upper-case HTML content type still counts as HTML.
	entries := Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			[]models.HeaderRecord{
				{Name: "Content-Type", Present: true, Value: "TEXT/HTML"},
			}, "plain body, no markup"),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
		t.Fatalf("TEXT/HTML entries = %+v", entries)
	}

	// A captured non-HTML content type wins over an
	// HTML-looking body (e.g. JSON embedding markup).
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/api", 200, "alice",
			[]models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "application/json"},
			}, `{"page":"<html></html>"}`),
	})
	if len(entries) != 0 {
		t.Fatalf("JSON content-type judged as HTML: %+v", entries)
	}

	// An absent content-type record does not decide; the
	// body is sniffed instead.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			[]models.HeaderRecord{
				{Name: "content-type", Present: false, Value: "text/html"},
			}, "no markup here"),
	})
	if len(entries) != 0 {
		t.Fatalf("absent content-type treated as HTML: %+v", entries)
	}
}

func TestCoverageMultipleCSPHeadersMergedAsIntersection(t *testing.T) {
	// Browsers enforce every delivered policy, so a second,
	// restrictive policy removes the first one's unsafe
	// shapes; restrictive directives from either survive.
	entries := Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(
				covCSPHeader("content-security-policy",
					"script-src 'unsafe-inline' 'unsafe-eval'; object-src 'none'"),
				covCSPHeader("content-security-policy",
					"script-src 'self'; base-uri 'self'; frame-ancestors 'none'"),
			), "<html></html>"),
	})
	if len(entries) != 0 {
		t.Fatalf("merged restrictive policies still flagged: %+v", entries)
	}

	// Unsafe-inline permitted by both policies stays loud,
	// while protections split across them still count.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(
				covCSPHeader("content-security-policy",
					"script-src 'unsafe-inline'; object-src 'none'"),
				covCSPHeader("content-security-policy",
					"script-src 'unsafe-inline'; base-uri 'self'; frame-ancestors 'none'"),
			), "<html></html>"),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictScriptUnsafeInline]; !ok || !e.Loud {
		t.Fatalf("unsafe-inline in both policies not loud: %+v", entries)
	}
	for _, v := range []string{VerdictObjectSrcUnset, VerdictBaseURIUnset,
		VerdictFrameAncestorsUnset} {
		if _, ok := by[v]; ok {
			t.Fatalf("split protections not merged, %s in %+v", v, entries)
		}
	}

	// A shape-less duplicate after a shaped header must not
	// erase the captured shape.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(
				covCSPHeader("content-security-policy", "script-src 'unsafe-inline'"),
				models.HeaderRecord{Name: "content-security-policy", Present: true},
			), "<html></html>"),
	})
	if _, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok {
		t.Fatalf("shape-less duplicate erased shape: %+v", entries)
	}
}

func TestCoverageHeaderMetaReportOnlyPrecedence(t *testing.T) {
	strong := "script-src 'nonce-abc123' 'strict-dynamic'; " +
		"object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
	metaUnsafe := `<html><head><meta http-equiv="Content-Security-Policy" ` +
		`content="script-src 'unsafe-inline'"></head></html>`

	// Enforcing header wins: the meta policy is not judged
	// and no meta-only signal is emitted.
	entries := Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(covCSPHeader("content-security-policy", strong)),
			metaUnsafe),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictStrongShape {
		t.Fatalf("header+meta entries = %+v", entries)
	}

	// Meta policy beats report-only: something is enforced.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(models.HeaderRecord{
				Name: "content-security-policy-report-only", Present: true,
			}), metaUnsafe),
	})
	by := verdicts(entries)
	if _, ok := by[VerdictMetaOnly]; !ok {
		t.Fatalf("meta+report-only missing meta-only: %+v", entries)
	}
	if _, ok := by[VerdictReportOnlyOnly]; ok {
		t.Fatalf("meta+report-only judged report-only-only: %+v", entries)
	}

	// Enforcing header beside report-only is judged on its
	// shape, not as report-only-only.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(
				covCSPHeader("content-security-policy", "script-src 'unsafe-eval'"),
				models.HeaderRecord{
					Name: "content-security-policy-report-only", Present: true,
				},
			), "<html></html>"),
	})
	by = verdicts(entries)
	if _, ok := by[VerdictScriptUnsafeEval]; !ok {
		t.Fatalf("enforcing+report-only missing eval verdict: %+v", entries)
	}
	if _, ok := by[VerdictReportOnlyOnly]; ok {
		t.Fatalf("enforcing+report-only judged report-only-only: %+v", entries)
	}
}

func TestCoverageMetaPolicyVariants(t *testing.T) {
	cases := []struct {
		name string
		body string
		ok   bool
		// check, when set, asserts on the parsed shape.
		check func(models.CSPShape) bool
	}{
		{"no meta tag", "<html><body>hi</body></html>", false, nil},
		{"unrelated meta", `<meta name="viewport" content="width=device-width">`, false, nil},
		{"no content attribute", `<meta http-equiv="Content-Security-Policy">`, false, nil},
		{"empty content", `<meta http-equiv="Content-Security-Policy" content="">`, false, nil},
		{"whitespace content", `<meta http-equiv="Content-Security-Policy" content="   ">`, false, nil},
		{
			"single-quoted attributes",
			`<meta http-equiv='Content-Security-Policy' content='script-src *'>`,
			true, func(s models.CSPShape) bool { return s.ScriptWildcard },
		},
		{
			"content before http-equiv",
			`<meta content="script-src 'unsafe-inline'" http-equiv="Content-Security-Policy">`,
			true, func(s models.CSPShape) bool { return s.ScriptUnsafeInline },
		},
		{
			"upper-case tag and spaced equals",
			`<META HTTP-EQUIV = "Content-Security-Policy" CONTENT = "script-src blob:">`,
			true, func(s models.CSPShape) bool { return s.ScriptDataBlob },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			shape, ok := metaPolicy(tc.body)
			if ok != tc.ok {
				t.Fatalf("metaPolicy(%q) ok = %v, want %v", tc.body, ok, tc.ok)
			}
			if tc.check != nil && !tc.check(shape) {
				t.Fatalf("metaPolicy(%q) shape = %+v", tc.body, shape)
			}
		})
	}

	// A malformed meta tag is not a policy: with headers
	// captured, the page is missing CSP, not meta-only.
	for _, body := range []string{
		`<html><head><meta http-equiv="Content-Security-Policy"></head></html>`,
		`<html><head><meta http-equiv="Content-Security-Policy" content="  "></head></html>`,
	} {
		entries := Analyze([]models.Exchange{
			covExchange("GET", "https://app.example.test/", 200, "alice",
				covHTMLHeaders(), body),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
			t.Fatalf("malformed meta %q entries = %+v", body, entries)
		}
	}
}

func TestCoverageBodyScanTruncation(t *testing.T) {
	meta := `<meta http-equiv="Content-Security-Policy" content="script-src 'self'">`

	// A meta policy beyond the scan cap is not seen; the
	// page reads as missing CSP rather than meta-only.
	entries := Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(), strings.Repeat("a", maxBodyScan)+meta),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictMissingOnHTML {
		t.Fatalf("meta beyond scan cap entries = %+v", entries)
	}

	// The same policy early in an oversized body is seen.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(), meta+strings.Repeat("a", maxBodyScan)),
	})
	if _, ok := verdicts(entries)[VerdictMetaOnly]; !ok {
		t.Fatalf("meta before scan cap entries = %+v", entries)
	}
}

func TestCoverageAggregationAndOrdering(t *testing.T) {
	strong := covCSPHeader("content-security-policy",
		"script-src 'nonce-abc123' 'strict-dynamic'; "+
			"object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
	entries := Analyze([]models.Exchange{
		covExchange("POST", "https://app.example.test/b", 200, "alice",
			covHTMLHeaders(), "<html></html>"),
		covExchange("GET", "https://app.example.test/z", 200, "alice",
			covHTMLHeaders(), "<html></html>"),
		// Same route as the next two once method case and
		// surrounding space are normalised.
		covExchange(" get ", "https://app.example.test/a", 201, "bob",
			covHTMLHeaders(), "<html></html>"),
		covExchange("GET", "https://app.example.test/a", 200, "alice",
			covHTMLHeaders(), "<html></html>"),
		covExchange("GET", "https://app.example.test/a", 200, "alice",
			covHTMLHeaders(), "<html></html>"),
		covExchange("GET", "https://app.example.test/a", 200, "alice",
			covHTMLHeaders(strong), "<html></html>"),
	})

	type key struct{ method, template, verdict string }
	var got []key
	for _, e := range entries {
		got = append(got, key{e.Method, e.Template, e.Verdict})
	}
	// Loud first; within a loudness band, method, then
	// template, then verdict.
	want := []key{
		{"GET", "/a", VerdictMissingOnHTML},
		{"GET", "/z", VerdictMissingOnHTML},
		{"POST", "/b", VerdictMissingOnHTML},
		{"GET", "/a", VerdictStrongShape},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %+v, want %+v (entries %+v)", got, want, entries)
	}

	agg := entries[0]
	if agg.Hits != 3 ||
		!reflect.DeepEqual(agg.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(agg.Statuses, []int{200, 201}) {
		t.Fatalf("aggregated entry = %+v", agg)
	}

	// ID-shaped segments fold into one template group.
	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/users/42", 200, "alice",
			covHTMLHeaders(), "<html></html>"),
		covExchange("GET", "https://app.example.test/users/99", 200, "bob",
			covHTMLHeaders(), "<html></html>"),
	})
	if len(entries) != 1 || entries[0].Template != "/users/{id}" || entries[0].Hits != 2 {
		t.Fatalf("id-template aggregation = %+v", entries)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"", "/"},
		{"https://app.example.test", "/"},
		{"https://app.example.test/", "/"},
		{"://missing-scheme", "/"},
		{"https://app.example.test/%zz", "/"},
		{"https://app.example.test/dashboard?next=/admin#top", "/dashboard"},
		{"https://app.example.test//a//b//", "/a/b"},
		// Matrix parameters are not route structure.
		{"https://app.example.test/app;v=1/dashboard;jsessionid=abc", "/app/dashboard"},
		{"https://app.example.test/;jsessionid=abc/dashboard", "/dashboard"},
		{"https://app.example.test/;jsessionid=abc", "/"},
		{"https://app.example.test/users/42/posts/7", "/users/{id}/posts/{id}"},
		{"https://app.example.test/users/123e4567-e89b-12d3-a456-426614174000",
			"/users/{id}"},
		// 24-hex ObjectId shape, either case.
		{"https://app.example.test/items/0123456789abcdef01234567", "/items/{id}"},
		{"https://app.example.test/items/0123456789ABCDEF01234567", "/items/{id}"},
		// 24 characters but not hex: a literal route slug.
		{"https://app.example.test/items/abcdefghijklmnopqrstuvwx",
			"/items/abcdefghijklmnopqrstuvwx"},
	}
	for _, tc := range cases {
		if got := templateOf(tc.raw); got != tc.want {
			t.Errorf("templateOf(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestCoverageIsIDShapedEdges(t *testing.T) {
	cases := []struct {
		seg  string
		want bool
	}{
		{"", false},
		{"0", true},
		{"007", true},
		{"12a", false},
		{"123e4567-e89b-12d3-a456-426614174000", true},
		// 36 chars, dashes in the wrong places.
		{"123e4567e-89b-12d3-a456-42661417400", false},
		{"0123456789abcdef01234567", true},
		{"0123456789ABCDEF01234567", true},
		// Non-hex only at the final character.
		{"0123456789abcdef0123456g", false},
		{"dashboard", false},
	}
	for _, tc := range cases {
		if got := isIDShaped(tc.seg); got != tc.want {
			t.Errorf("isIDShaped(%q) = %v, want %v", tc.seg, got, tc.want)
		}
	}
	if isAllDigits("") {
		t.Error("isAllDigits(\"\") = true, want false")
	}
}

func TestCoverageStrongShapeBlockers(t *testing.T) {
	strong := models.CSPShape{
		ScriptStrictDynamic: true, ObjectSrcNone: true,
		BaseURISet: true, FrameAncestorsSet: true,
	}
	judge := func(shape models.CSPShape) map[string]Entry {
		return verdicts(Analyze([]models.Exchange{
			covExchange("GET", "https://app.example.test/", 200, "alice",
				covHTMLHeaders(models.HeaderRecord{
					Name: "content-security-policy", Present: true, CSP: &shape,
				}), "<html></html>"),
		}))
	}

	if by := judge(strong); len(by) != 1 {
		t.Fatalf("strict-dynamic-only strong shape = %+v", by)
	} else if _, ok := by[VerdictStrongShape]; !ok {
		t.Fatalf("strict-dynamic-only shape not strong: %+v", by)
	}

	nonce := strong
	nonce.ScriptStrictDynamic = false
	nonce.ScriptNonceOrHash = true
	nonce.ScriptUnsafeInline = true // superseded by the nonce
	if by := judge(nonce); len(by) != 1 {
		t.Fatalf("nonce strong shape = %+v", by)
	} else if _, ok := by[VerdictStrongShape]; !ok {
		t.Fatalf("nonce shape not strong: %+v", by)
	}

	blockers := []struct {
		name    string
		mutate  func(*models.CSPShape)
		verdict string
	}{
		{"unsafe-inline", func(s *models.CSPShape) { s.ScriptUnsafeInline = true },
			VerdictScriptUnsafeInline},
		{"unsafe-eval", func(s *models.CSPShape) { s.ScriptUnsafeEval = true },
			VerdictScriptUnsafeEval},
		{"wildcard", func(s *models.CSPShape) { s.ScriptWildcard = true },
			VerdictScriptWildcard},
		{"data-blob", func(s *models.CSPShape) { s.ScriptDataBlob = true },
			VerdictScriptDataBlob},
		{"object-src", func(s *models.CSPShape) { s.ObjectSrcNone = false },
			VerdictObjectSrcUnset},
		{"base-uri", func(s *models.CSPShape) { s.BaseURISet = false },
			VerdictBaseURIUnset},
		{"frame-ancestors", func(s *models.CSPShape) { s.FrameAncestorsSet = false },
			VerdictFrameAncestorsUnset},
	}
	for _, b := range blockers {
		t.Run(b.name, func(t *testing.T) {
			shape := strong
			b.mutate(&shape)
			by := judge(shape)
			if _, ok := by[VerdictStrongShape]; ok {
				t.Fatalf("%s shape still strong: %+v", b.name, by)
			}
			if _, ok := by[b.verdict]; !ok {
				t.Fatalf("%s shape missing %s: %+v", b.name, b.verdict, by)
			}
		})
	}

	// No nonce/hash and no strict-dynamic: quiet gaps may
	// be absent, but the shape is not the strong shape.
	plain := strong
	plain.ScriptStrictDynamic = false
	if by := judge(plain); len(by) != 0 {
		t.Fatalf("plain 'self'-style shape = %+v, want no entries", by)
	}
}

func TestCoverageScriptSourceVariants(t *testing.T) {
	// blob: alone (the original suite exercised data:),
	// and unsafe-inline inherited from default-src when
	// script-src is absent.
	entries := Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(covCSPHeader("content-security-policy",
				"default-src 'unsafe-inline'; script-src blob:")), "<html></html>"),
	})
	by := verdicts(entries)
	if e, ok := by[VerdictScriptDataBlob]; !ok || !e.Loud {
		t.Fatalf("blob: script source not loud: %+v", entries)
	}
	if _, ok := by[VerdictScriptUnsafeInline]; ok {
		t.Fatalf("default-src unsafe-inline leaked past script-src: %+v", entries)
	}

	entries = Analyze([]models.Exchange{
		covExchange("GET", "https://app.example.test/", 200, "alice",
			covHTMLHeaders(covCSPHeader("content-security-policy",
				"default-src 'unsafe-inline'")), "<html></html>"),
	})
	if e, ok := verdicts(entries)[VerdictScriptUnsafeInline]; !ok || !e.Loud {
		t.Fatalf("default-src unsafe-inline not loud: %+v", entries)
	}
}

func TestCoverageDetailPhrases(t *testing.T) {
	phrases := map[string]string{
		VerdictMissingOnHTML:       "no Content-Security-Policy",
		VerdictReportOnlyOnly:      "report-only",
		VerdictScriptUnsafeInline:  "'unsafe-inline'",
		VerdictScriptUnsafeEval:    "'unsafe-eval'",
		VerdictScriptWildcard:      "wildcard",
		VerdictScriptDataBlob:      "data:/blob:",
		VerdictObjectSrcUnset:      "object-src 'none'",
		VerdictBaseURIUnset:        "base-uri",
		VerdictFrameAncestorsUnset: "frame-ancestors",
		VerdictMetaOnly:            "meta tag only",
		VerdictStrongShape:         "strong CSP shape",
		VerdictUnjudgeable:         "unjudgeable",
	}
	for verdict, phrase := range phrases {
		e := Entry{
			Template: "/dashboard", Method: "GET", Verdict: verdict,
			Identities: []string{"alice", "bob"}, Hits: 3, Statuses: []int{200, 201},
		}
		d := e.Detail()
		for _, want := range []string{"GET /dashboard", phrase,
			"3 hit(s)", "alice, bob", "[200 201]"} {
			if !strings.Contains(d, want) {
				t.Errorf("%s detail %q missing %q", verdict, d, want)
			}
		}
	}

	// An unknown verdict falls back to the unjudgeable
	// wording rather than rendering empty.
	e := Entry{Template: "/x", Method: "GET", Verdict: "cspguard_future",
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); !strings.Contains(d, "unjudgeable") {
		t.Fatalf("unknown-verdict detail = %q", d)
	}
}
