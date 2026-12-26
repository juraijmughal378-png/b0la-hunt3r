package smuggleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Sort tie-breakers beyond loudness: same loudness and method
// must order by template, and same template by verdict, so
// reports are deterministic regardless of map iteration order.
func TestCoverageSortByTemplateThenVerdict(t *testing.T) {
	zeta := exchange(200, hdr("content-length", "transfer-encoding"), hdr())
	zeta.URL = "https://app.example.test/zeta"
	alpha := exchange(200, hdr("content-length", "transfer-encoding"), hdr())
	alpha.URL = "https://app.example.test/alpha"
	entries := Analyze([]models.Exchange{zeta, alpha})
	if len(entries) != 2 || entries[0].Template != "/alpha" ||
		entries[1].Template != "/zeta" {
		t.Fatalf("template order = %+v", entries)
	}

	// One exchange producing three loud verdicts on the same
	// method+template: verdict string decides the order.
	entries = Analyze([]models.Exchange{
		exchange(200,
			hdr("content-length", "transfer-encoding", "transfer_encoding"),
			hdr("content-length", "transfer-encoding")),
	})
	want := []string{
		VerdictCLTEBothServed, VerdictResponseCLTE, VerdictTEObfuscatedName,
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict || !entries[i].Loud {
			t.Fatalf("entries[%d] = %+v, want verdict %s", i, entries[i], verdict)
		}
	}

	// Same loudness, different methods: method decides before
	// template, even when the later method has the earlier path.
	get := exchange(200, hdr("content-length", "transfer-encoding"), hdr())
	get.Method, get.URL = "GET", "https://app.example.test/zzz"
	post := exchange(200, hdr("content-length", "transfer-encoding"), hdr())
	post.URL = "https://app.example.test/aaa"
	entries = Analyze([]models.Exchange{post, get})
	if len(entries) != 2 || entries[0].Method != "GET" ||
		entries[1].Method != "POST" {
		t.Fatalf("method order = %+v", entries)
	}
}

// A header record that was captured as absent must not count
// as an obfuscated variant, and variant matching is
// case-insensitive with tab padding treated as whitespace.
func TestCoverageObfuscatedAbsentCaseAndPadding(t *testing.T) {
	absent := []models.HeaderRecord{
		{Name: "transfer_encoding", Present: false},
		{Name: "x-transfer-encoding", Present: false},
		{Name: " transfer-encoding ", Present: false},
	}
	if got := obfuscatedTEVariants(absent); len(got) != 0 {
		t.Fatalf("absent variants = %v", got)
	}
	if got := obfuscatedTEVariants(nil); len(got) != 0 {
		t.Fatalf("nil variants = %v", got)
	}
	entries := Analyze([]models.Exchange{exchange(200, absent, hdr())})
	if len(entries) != 0 {
		t.Fatalf("absent-only entries = %+v", entries)
	}

	for name, label := range map[string]string{
		"TRANSFER_ENCODING":     "transfer_encoding",
		"X-Transfer-Encoding":   "x-transfer-encoding",
		"\ttransfer-encoding\t": "transfer-encoding (whitespace-padded name)",
		"  Transfer-Encoding  ": "transfer-encoding (whitespace-padded name)",
		"transfer-encoding\t":   "transfer-encoding (whitespace-padded name)",
	} {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr("content-length", name), hdr()),
		})
		e, ok := verdicts(entries)[VerdictTEObfuscatedName]
		if !ok || len(e.Headers) != 1 || e.Headers[0] != label {
			t.Fatalf("name %q entries = %+v, want label %q", name, entries, label)
		}
	}

	// Near-miss spellings are not variants. (Hardening
	// 2026-12-16: "transfer-encoding:" and
	// "transfer encoding" moved to the variant list —
	// double-colon and internal-space spellings are
	// classic parser-disagreement probes. Hardening
	// 2026-12-19: "x-transfer_encoding" likewise moved
	// to the variant list — stacking the x- prefix with
	// the underscore spelling is the same shape, see
	// TestH19StackedVariantCombosLoud.)
	for _, name := range []string{
		"transfer-encodingg", "transfer--encoding",
		"te", "transfer-encoding",
	} {
		if got := obfuscatedTEVariants(hdr(name)); len(got) != 0 {
			t.Fatalf("near-miss %q variants = %v", name, got)
		}
	}
}

// Distinct variants in one exchange aggregate into one entry
// whose Headers union is sorted; a repeated variant in the
// same exchange is de-duplicated before aggregation.
func TestCoverageObfuscatedAggregation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange(200, hdr("x-transfer-encoding", "transfer_encoding",
			"transfer_encoding"), hdr()),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictTEObfuscatedName {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if len(e.Headers) != 2 || e.Headers[0] != "transfer_encoding" ||
		e.Headers[1] != "x-transfer-encoding" {
		t.Fatalf("headers = %v", e.Headers)
	}
	// One hit is recorded per distinct variant, so a single
	// exchange carrying two variants contributes two hits.
	if e.Hits != 2 {
		t.Fatalf("hits = %d, want 2 (one per distinct variant)", e.Hits)
	}

	// A second exchange adds its variant to the same entry.
	// The padded name is obfuscated-only: it must not also
	// count as canonical Transfer-Encoding (models.HasHeader
	// trims padded names since wave 17), which added a
	// spurious quiet chunked entry beside the loud one —
	// canonical framing is exact-name, see canonicalHeader.
	second := exchange(201, hdr(" transfer-encoding"), hdr())
	second.IdentityLabel = "bob"
	entries = Analyze([]models.Exchange{
		exchange(200, hdr("transfer_encoding"), hdr()), second,
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e = entries[0]
	if e.Hits != 2 || len(e.Headers) != 2 ||
		len(e.Identities) != 2 || len(e.Statuses) != 2 {
		t.Fatalf("aggregated = %+v", e)
	}
}

// Matrix parameters are dropped from every segment, segments
// that become empty after that drop are skipped, and a path
// with no surviving segments templates to the root.
func TestCoverageTemplateMatrixParamsAndRoot(t *testing.T) {
	cases := map[string]string{
		"https://app.example.test/users/42;jsessionid=abc/profile;v=2": "/users/{id}/profile",
		"https://app.example.test/submit;jsessionid=abc":               "/submit",
		"https://app.example.test/;jsessionid=abc":                     "/",
		"https://app.example.test/;foo/bar":                            "/bar",
		"https://app.example.test/":                                    "/",
		"https://app.example.test":                                     "/",
		"":                                                             "/",
		"https://app.example.test/submit?next=/admin#frag":             "/submit",
		"https://app.example.test//users//42//":                        "/users/{id}",
		"users/42":                                                     "/users/{id}",
		"/a;b;c/d":                                                     "/a/d",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Errorf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

// ID-shaped segments: numeric, UUID-shaped (hyphen positions
// only) and 24-hex ObjectId-shaped segments fold to {id};
// 24-character non-hex and misplaced-hyphen segments do not.
func TestCoverageIDShapedVariants(t *testing.T) {
	yes := []string{
		"0", "007", "123456789",
		"123e4567-e89b-12d3-a456-426614174000",
		"123E4567-E89B-12D3-A456-426614174000",
		"0123456789abcdef01234567",
		"0123456789ABCDEF01234567",
		"0123456789aBcDeF01234567",
	}
	for _, seg := range yes {
		if !isIDShaped(seg) {
			t.Errorf("isIDShaped(%q) = false, want true", seg)
		}
	}
	no := []string{
		"", "42a", "a42", "12-34",
		"123e4567e-89b-12d3-a456-426614174000", // hyphen shifted
		"123e4567-e89b-12d3-a456-42661417400",  // 35 chars
		"0123456789abcdef0123456g",             // 24 chars, non-hex tail
		"zzzzzzzzzzzzzzzzzzzzzzzz",             // 24 non-hex letters
		"0123456789abcdef0123456-",             // 24 chars with hyphen
		"0123456789abcdef0123456",              // 23 hex
		"0123456789abcdef012345678",            // 25 hex
	}
	for _, seg := range no {
		if isIDShaped(seg) {
			t.Errorf("isIDShaped(%q) = true, want false", seg)
		}
	}

	// The same shapes fold through the full template path.
	if got := templateOf(
		"https://app.example.test/items/123e4567-e89b-12d3-a456-426614174000/edit",
	); got != "/items/{id}/edit" {
		t.Fatalf("uuid template = %q", got)
	}
	if got := templateOf(
		"https://app.example.test/items/0123456789abcdef01234567",
	); got != "/items/{id}" {
		t.Fatalf("objectid template = %q", got)
	}
	// A 24-letter lowercase slug is a route word, not an ID.
	if got := templateOf(
		"https://app.example.test/abcdefghijklmnopqrstuvwx",
	); got != "/abcdefghijklmnopqrstuvwx" {
		t.Fatalf("slug template = %q", got)
	}
}

// Status boundaries: served is exactly 200-399, refused is
// 400+, and anything below 200 judges nothing on either
// side. The response verdict has no upper status bound.
func TestCoverageStatusBoundaries(t *testing.T) {
	both := hdr("content-length", "transfer-encoding")
	for status, want := range map[int]string{
		0: "", 100: "", 199: "",
		200: VerdictCLTEBothServed, 399: VerdictCLTEBothServed,
		400: VerdictCLTEBothRefused, 599: VerdictCLTEBothRefused,
	} {
		entries := Analyze([]models.Exchange{exchange(status, both, hdr())})
		if want == "" {
			if len(entries) != 0 {
				t.Errorf("CL+TE status %d entries = %+v, want none", status, entries)
			}
		} else if len(entries) != 1 || entries[0].Verdict != want {
			t.Errorf("CL+TE status %d entries = %+v, want %s", status, entries, want)
		}
	}

	// Chunked and obfuscated verdicts require served, exactly.
	for _, status := range []int{199, 400} {
		entries := Analyze([]models.Exchange{
			exchange(status, hdr("transfer-encoding"), hdr()),
			exchange(status, hdr("transfer_encoding"), hdr()),
		})
		if len(entries) != 0 {
			t.Errorf("status %d entries = %+v, want none", status, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		exchange(399, hdr("transfer-encoding"), hdr()),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictChunkedRequest {
		t.Fatalf("chunked 399 entries = %+v", entries)
	}

	// Response CL+TE: gated at >=200 only, so error responses
	// carrying both framing headers are still loud.
	for status, want := range map[int]bool{
		199: false, 200: true, 302: true, 404: true, 500: true,
	} {
		entries := Analyze([]models.Exchange{exchange(status, hdr(), both)})
		if want && (len(entries) != 1 ||
			entries[0].Verdict != VerdictResponseCLTE) {
			t.Errorf("response status %d entries = %+v", status, entries)
		}
		if !want && len(entries) != 0 {
			t.Errorf("response status %d entries = %+v, want none", status, entries)
		}
	}

	// One framing header alone (or none) on the request is
	// never a CL+TE verdict, and CL-only is not inventoried.
	for _, req := range [][]models.HeaderRecord{
		hdr("content-length"), hdr(), {},
	} {
		if entries := Analyze([]models.Exchange{
			exchange(200, req, hdr()),
		}); len(entries) != 0 {
			t.Fatalf("req %v entries = %+v", req, entries)
		}
	}
}

// Canonical framing names match case-insensitively, absent
// records do not count, and each captured side is judged
// even when the other side was not captured.
func TestCoveragePresentFalseAndCanonicalCase(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange(200, hdr("Content-Length", "TRANSFER-ENCODING"), hdr()),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCLTEBothServed {
		t.Fatalf("mixed-case entries = %+v", entries)
	}

	absentCL := []models.HeaderRecord{
		{Name: "content-length", Present: false},
		{Name: "transfer-encoding", Present: true},
	}
	entries = Analyze([]models.Exchange{exchange(200, absentCL, hdr())})
	if len(entries) != 1 || entries[0].Verdict != VerdictChunkedRequest {
		t.Fatalf("absent-CL entries = %+v, want chunked only", entries)
	}

	absentRespTE := []models.HeaderRecord{
		{Name: "content-length", Present: true},
		{Name: "transfer-encoding", Present: false},
	}
	entries = Analyze([]models.Exchange{exchange(200, hdr(), absentRespTE)})
	if len(entries) != 0 {
		t.Fatalf("absent response TE entries = %+v", entries)
	}

	// Request side judged when the response was not captured,
	// and vice versa with an empty (but captured) request.
	entries = Analyze([]models.Exchange{
		exchange(200, hdr("content-length", "transfer-encoding"), nil),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCLTEBothServed {
		t.Fatalf("nil-response entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		exchange(200, hdr(), hdr("content-length", "transfer-encoding")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictResponseCLTE {
		t.Fatalf("empty-request entries = %+v", entries)
	}
}

// Aggregation normalises method case/whitespace, de-duplicates
// identities and statuses, sorts both, and keeps distinct
// methods in distinct entries. Empty input yields an empty
// (non-nil) result.
func TestCoverageAggregationNormalisation(t *testing.T) {
	if got := Analyze(nil); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(nil) = %#v", got)
	}
	if got := Analyze([]models.Exchange{}); got == nil || len(got) != 0 {
		t.Fatalf("Analyze(empty) = %#v", got)
	}

	both := hdr("content-length", "transfer-encoding")
	mk := func(method, identity string, status int) models.Exchange {
		ex := exchange(status, both, hdr())
		ex.Method, ex.IdentityLabel = method, identity
		return ex
	}
	entries := Analyze([]models.Exchange{
		mk(" post ", "bob", 201),
		mk("POST", "alice", 200),
		mk("Post", "bob", 201), // duplicate identity+status
		mk("get", "alice", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	// GET sorts before POST at equal loudness.
	if entries[0].Method != "GET" || entries[0].Hits != 1 {
		t.Fatalf("get entry = %+v", entries[0])
	}
	post := entries[1]
	if post.Method != "POST" || post.Hits != 3 {
		t.Fatalf("post entry = %+v", post)
	}
	if len(post.Identities) != 2 || post.Identities[0] != "alice" ||
		post.Identities[1] != "bob" {
		t.Fatalf("identities = %v", post.Identities)
	}
	if len(post.Statuses) != 2 || post.Statuses[0] != 200 ||
		post.Statuses[1] != 201 {
		t.Fatalf("statuses = %v", post.Statuses)
	}
	if len(post.Headers) != 0 {
		t.Fatalf("headers = %v, want none for CL+TE verdict", post.Headers)
	}
}

// Detail wording per verdict: loud verdicts carry the
// signal-only caveat and a fix, quiet ones do not, identity
// and header lists are joined, and an unknown verdict falls
// back to the chunked-request wording.
func TestCoverageDetailVariants(t *testing.T) {
	base := Entry{Template: "/submit", Method: "POST",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201},
		Headers:  []string{"transfer_encoding", "x-transfer-encoding"}}
	cases := []struct {
		verdict string
		want    []string
		absent  []string
	}{
		{VerdictCLTEBothServed,
			[]string{"both Content-Length and Transfer-Encoding",
				"signal only", "fix:", "3 hit(s)", "alice, bob", "[200 201]"},
			nil},
		{VerdictTEObfuscatedName,
			[]string{"obfuscated Transfer-Encoding name",
				"transfer_encoding, x-transfer-encoding",
				"signal only", "fix:"},
			nil},
		{VerdictResponseCLTE,
			[]string{"responded with both", "signal only", "fix:"},
			nil},
		{VerdictCLTEBothRefused,
			[]string{"was refused", "good rejection"},
			[]string{"signal only", "fix:"}},
		{VerdictChunkedRequest,
			[]string{"chunked (Transfer-Encoding only)", "inventoried"},
			[]string{"signal only", "fix:"}},
		{"smuggleguard_unknown_future_verdict",
			[]string{"unjudged verdict"}, // 2026-12-26: unknown makes no chunked claim
			nil},
	}
	for _, tc := range cases {
		e := base
		e.Verdict = tc.verdict
		d := e.Detail()
		if !strings.HasPrefix(d, "POST /submit ") {
			t.Errorf("%s detail prefix = %q", tc.verdict, d)
		}
		for _, want := range tc.want {
			if !strings.Contains(d, want) {
				t.Errorf("%s detail missing %q: %s", tc.verdict, want, d)
			}
		}
		for _, absent := range tc.absent {
			if strings.Contains(d, absent) {
				t.Errorf("%s detail unexpectedly contains %q: %s",
					tc.verdict, absent, d)
			}
		}
	}

	// Zero-value entry still renders without panicking.
	if d := (Entry{}).Detail(); !strings.Contains(d, "unjudged verdict") {
		t.Fatalf("zero detail = %q", d)
	}
}
