package dirlisting

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Coverage-hardening tests: each strong marker in
// isolation, the 403 rule's narrowness, status
// boundaries, body-scan truncation, aggregation and
// ordering, and template/ID-shape edge cases.

func dlCovEx(method, url string, status int, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: method,
		URL: url, Status: status, ResponseBody: body}
}

const dlCovTitleOnly = `<html><head><title>Index of /backups</title></head>` +
	`<body>files</body></html>`

func TestCovStrongMarkersInIsolation(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"title only", dlCovTitleOnly, []string{"title-index-of"}},
		{"title case and space", `<TITLE>  index OF /backups</TITLE>`,
			[]string{"title-index-of"}},
		{"h1 with attributes", `<h1 class="hdr"> Index of /uploads</h1>`,
			[]string{"h1-index-of"}},
		{"apache footer shape",
			`Index of /backups <address>Apache Server at app.example.test Port 443</address>`,
			[]string{"apache-footer"}},
		{"last modified shape",
			`Index of /backups <th>Last modified</th>`,
			[]string{"last-modified-table"}},
		{"nginx shape without index-of text",
			`<pre><a href="../">../</a><a href="a.txt">a.txt</a></pre> Last modified`,
			[]string{"nginx-autoindex"}},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{
			dlCovEx("GET", "https://app.example.test/backups/", 200, tc.body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Fatalf("%s: entries = %+v", tc.name, entries)
		}
		if !reflect.DeepEqual(entries[0].Markers, tc.want) {
			t.Fatalf("%s: markers = %v, want %v", tc.name, entries[0].Markers, tc.want)
		}
	}
}

func TestCovPartialMarkersDoNotFlag(t *testing.T) {
	bodies := map[string]string{
		"index of without slash": `Index of backups Apache Server at x Last modified`,
		"title without slash":    `<title>Index of backups</title>`,
		"apache footer alone":    `<address>Apache Server at app.example.test</address>`,
		"last modified alone":    `<th>Last modified</th><p>changelog</p>`,
		"nginx parent alone":     `<a href="../">../</a><a href="a.txt">a.txt</a>`,
		"empty body":             ``,
		"malformed html":         `<title Index of /backups <h1 Index of /`,
		"plain page":             `<title>Home</title><a href="/x">x</a>`,
	}
	for name, body := range bodies {
		entries := Analyze([]models.Exchange{
			dlCovEx("GET", "https://app.example.test/backups/", 200, body)})
		if len(entries) != 0 {
			t.Fatalf("%s: flagged %+v", name, entries)
		}
	}
}

func TestCovParentLinkShapes(t *testing.T) {
	// href variants the themed-listing shape accepts.
	for _, href := range []string{"../", "..", "./", "."} {
		body := `<a href="` + href + `">Parent Directory</a>` +
			`<a href="a.zip">a.zip</a><a href="b.zip">b.zip</a>`
		entries := Analyze([]models.Exchange{
			dlCovEx("GET", "https://app.example.test/backups/", 200, body)})
		if len(entries) != 1 || entries[0].Verdict != VerdictParentLink {
			t.Fatalf("href %q: entries = %+v", href, entries)
		}
		want := []string{"file-listing-links", "parent-directory-link"}
		if !reflect.DeepEqual(entries[0].Markers, want) {
			t.Fatalf("href %q: markers = %v, want %v", href, entries[0].Markers, want)
		}
	}
	// Exactly two anchors total is below the listing
	// threshold: parent plus a single file link.
	two := `<a href="../">Parent Directory</a><a href="a.zip">a.zip</a>`
	if entries := Analyze([]models.Exchange{
		dlCovEx("GET", "https://app.example.test/backups/", 200, two)}); len(entries) != 0 {
		t.Fatalf("two-anchor page flagged: %+v", entries)
	}
	// Whitespace inside the parent anchor text is fine.
	spaced := "<a href=\"../\">\n  Parent Directory\n</a>" +
		`<a href="a.zip">a.zip</a><a href="b.zip">b.zip</a>`
	if entries := Analyze([]models.Exchange{
		dlCovEx("GET", "https://app.example.test/backups/", 200, spaced)}); len(entries) != 1 {
		t.Fatalf("spaced parent link: entries = %+v", entries)
	}
}

func TestCovBlockedRuleIsNarrow(t *testing.T) {
	url := "https://app.example.test/files/"
	// An h1 marker in a 403 body is enough, like a title.
	entries := Analyze([]models.Exchange{
		dlCovEx("GET", url, 403, `<h1>Index of /files</h1>`)})
	if len(entries) != 1 || entries[0].Verdict != VerdictBlocked ||
		!reflect.DeepEqual(entries[0].Markers, []string{"index-of-in-403-body"}) ||
		!reflect.DeepEqual(entries[0].Statuses, []int{403}) {
		t.Fatalf("h1 403: entries = %+v", entries)
	}
	// Weaker or non-title/h1 shapes in a 403 do not
	// prove autoindex behind the refusal.
	for name, body := range map[string]string{
		"plain refusal":  `<title>403 Forbidden</title>`,
		"apache shape":   `Index of /files Apache Server at app.example.test`,
		"nginx shape":    `<a href="../">../</a> Last modified`,
		"parent link":    `<a href="../">Parent Directory</a><a href="a">a</a><a href="b">b</a>`,
		"empty body":     ``,
		"last modified":  `Index of /files Last modified`,
		"title no slash": `<title>Index of files</title>`,
		"index in prose": `<p>the index of /files is forbidden</p>`,
	} {
		if got := Analyze([]models.Exchange{dlCovEx("GET", url, 403, body)}); len(got) != 0 {
			t.Fatalf("403 %s: flagged %+v", name, got)
		}
	}
}

func TestCovStatusBoundaries(t *testing.T) {
	url := "https://app.example.test/backups/"
	for _, status := range []int{0, 100, 199, 300, 301, 401, 404, 500} {
		if got := Analyze([]models.Exchange{
			dlCovEx("GET", url, status, dlCovTitleOnly)}); len(got) != 0 {
			t.Fatalf("status %d flagged: %+v", status, got)
		}
	}
	for _, status := range []int{200, 204, 206, 299} {
		got := Analyze([]models.Exchange{dlCovEx("GET", url, status, dlCovTitleOnly)})
		if len(got) != 1 || got[0].Verdict != VerdictServed ||
			!reflect.DeepEqual(got[0].Statuses, []int{status}) {
			t.Fatalf("status %d: entries = %+v", status, got)
		}
	}
}

func TestCovOversizedBodyTruncation(t *testing.T) {
	url := "https://app.example.test/backups/"
	pad := strings.Repeat("x", maxBodyScan)
	// Marker inside the scanned window of an oversized
	// body still flags, for both 2xx and 403.
	if got := Analyze([]models.Exchange{
		dlCovEx("GET", url, 200, dlCovTitleOnly+pad)}); len(got) != 1 ||
		got[0].Verdict != VerdictServed {
		t.Fatalf("oversized 200 marker-first: %+v", got)
	}
	if got := Analyze([]models.Exchange{
		dlCovEx("GET", url, 403, dlCovTitleOnly+pad)}); len(got) != 1 ||
		got[0].Verdict != VerdictBlocked {
		t.Fatalf("oversized 403 marker-first: %+v", got)
	}
	// Marker beyond the scan bound is not seen: the
	// bound, not the body, decides.
	if got := Analyze([]models.Exchange{
		dlCovEx("GET", url, 200, pad+dlCovTitleOnly)}); len(got) != 0 {
		t.Fatalf("oversized 200 marker-last flagged: %+v", got)
	}
	if got := Analyze([]models.Exchange{
		dlCovEx("GET", url, 403, pad+dlCovTitleOnly)}); len(got) != 0 {
		t.Fatalf("oversized 403 marker-last flagged: %+v", got)
	}
}

func TestCovAggregationUnionsAndNormalisation(t *testing.T) {
	url := "https://app.example.test/backups/"
	bob := dlCovEx(" get ", url, 206, `<h1>Index of /backups</h1>`)
	bob.IdentityLabel = "bob"
	entries := Analyze([]models.Exchange{
		dlCovEx("GET", url, 200, dlCovTitleOnly),
		bob,
		dlCovEx("GET", url, 200, dlCovTitleOnly), // alice again: dedup
	})
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := entries[0]
	if e.Method != "GET" || e.Hits != 3 {
		t.Fatalf("method/hits = %q/%d", e.Method, e.Hits)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v", e.Identities)
	}
	if !reflect.DeepEqual(e.Statuses, []int{200, 206}) {
		t.Fatalf("statuses = %v", e.Statuses)
	}
	if !reflect.DeepEqual(e.Markers, []string{"h1-index-of", "title-index-of"}) {
		t.Fatalf("markers = %v", e.Markers)
	}
	// Same listing under different numeric IDs groups
	// into one templated entry.
	entries = Analyze([]models.Exchange{
		dlCovEx("GET", "https://app.example.test/users/42/backups/", 200, dlCovTitleOnly),
		dlCovEx("GET", "https://app.example.test/users/99/backups/", 200, dlCovTitleOnly),
	})
	if len(entries) != 1 || entries[0].Template != "/users/{id}/backups" ||
		entries[0].Hits != 2 {
		t.Fatalf("id-grouped entries = %+v", entries)
	}
}

func TestCovOrderingMethodTemplateVerdict(t *testing.T) {
	parent := `<a href="../">Parent Directory</a>` +
		`<a href="a.zip">a.zip</a><a href="b.zip">b.zip</a>`
	entries := Analyze([]models.Exchange{
		dlCovEx("POST", "https://app.example.test/aaa/", 200, dlCovTitleOnly),
		dlCovEx("GET", "https://app.example.test/zzz/", 200, dlCovTitleOnly),
		dlCovEx("GET", "https://app.example.test/aaa/", 200, dlCovTitleOnly),
		dlCovEx("GET", "https://app.example.test/aaa/", 403, dlCovTitleOnly),
		dlCovEx("GET", "https://app.example.test/aaa/", 200, parent),
		dlCovEx("HEAD", "https://app.example.test/aaa/", 200, dlCovTitleOnly),
	})
	type triple struct{ method, template, verdict string }
	var got []triple
	for _, e := range entries {
		if !e.Loud {
			t.Fatalf("entry not loud: %+v", e)
		}
		got = append(got, triple{e.Method, e.Template, e.Verdict})
	}
	want := []triple{
		{"GET", "/aaa", VerdictBlocked},
		{"GET", "/aaa", VerdictParentLink},
		{"GET", "/aaa", VerdictServed},
		{"GET", "/zzz", VerdictServed},
		{"HEAD", "/aaa", VerdictServed},
		{"POST", "/aaa", VerdictServed},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("order = %+v, want %+v", got, want)
	}
}

func TestCovEmptyInput(t *testing.T) {
	for _, in := range [][]models.Exchange{nil, {}} {
		got := Analyze(in)
		if got == nil || len(got) != 0 {
			t.Fatalf("Analyze(%v) = %#v, want empty non-nil", in, got)
		}
	}
}

func TestCovDetailVariants(t *testing.T) {
	blocked := Entry{Template: "/files", Method: "GET", Verdict: VerdictBlocked,
		Identities: []string{"alice", "bob"}, Hits: 2, Statuses: []int{403},
		Markers: []string{"index-of-in-403-body"}}
	d := blocked.Detail()
	for _, want := range []string{"GET /files refused", "index-of-in-403-body",
		"autoindex is enabled behind the refusal", "2 hit(s)",
		"identities alice, bob", "statuses [403]", "signal only",
		"disable autoindex"} {
		if !strings.Contains(d, want) {
			t.Fatalf("blocked detail missing %q: %s", want, d)
		}
	}
	// An unrecognised verdict renders an honest
	// not-judged sentence, never a fabricated
	// parent-link claim (2026-12-26 wave-7).
	unknown := Entry{Template: "/x", Method: "GET", Verdict: "something_else",
		Hits: 1, Statuses: []int{200}}
	if d := unknown.Detail(); !strings.Contains(d, "unrecognised directory-listing verdict") {
		t.Fatalf("unknown verdict detail = %s", d)
	}
	// Empty evidence renders an honest not-judged
	// sentence, never a fabricated listing claim (wave5).
	empty := Entry{Verdict: VerdictServed}
	if d := empty.Detail(); !strings.Contains(d, "does not support") {
		t.Fatalf("empty detail = %s", d)
	}
}

func TestCovTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                    "/",
		"https://app.example.test":            "/",
		"https://app.example.test/":           "/",
		"https://app.example.test//backups//": "/backups",
		"https://app.example.test/backups/?download=1#frag": "/backups",
		// Matrix parameters are dropped from a segment.
		"https://app.example.test/backups;jsessionid=ABC123/files": "/backups/files",
		// A segment that is only a matrix parameter
		// contributes nothing.
		"https://app.example.test/files/;jsessionid=ABC123/report": "/files/report",
		"https://app.example.test/;jsessionid=ABC123":              "/",
		// ID shapes fold; lookalikes do not.
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/files": "/users/{id}/files",
		"https://app.example.test/users/507f1f77bcf86cd799439011/files":             "/users/{id}/files",
		"https://app.example.test/users/507F1F77BCF86CD799439011/files":             "/users/{id}/files",
		"https://app.example.test/users/not-hex-identifier-value/files":             "/users/not-hex-identifier-value/files",
		"https://app.example.test/users/not-a-uuid-but-thirty-six-chars-long/files": "/users/not-a-uuid-but-thirty-six-chars-long/files",
		"https://app.example.test/users/0042/files":                                 "/users/{id}/files",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestCovIsIDShaped(t *testing.T) {
	cases := map[string]bool{
		"":                                     false,
		"42":                                   true,
		"0042":                                 true,
		"42a":                                  false,
		"a42":                                  false,
		"550e8400-e29b-41d4-a716-446655440000": true,
		// Dash positions alone decide the 36-char shape;
		// hex content is not validated (grouping only).
		"zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz": true,
		"550e8400e29b-41d4-a716-4466554400000": false, // dashes shifted
		"507f1f77bcf86cd799439011":             true,  // 24 hex
		"507F1F77BCF86CD799439011":             true,  // 24 hex, upper
		"507f1f77bcf86cd79943901g":             false, // 24, non-hex tail
		"507f1f77bcf86cd79943901":              false, // 23 hex: too short
		"507f1f77bcf86cd7994390111":            false, // 25 hex: too long
		"backups":                              false,
	}
	for seg, want := range cases {
		if got := isIDShaped(seg); got != want {
			t.Fatalf("isIDShaped(%q) = %v, want %v", seg, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("0") || isAllDigits("1a") {
		t.Fatalf("isAllDigits edge cases wrong")
	}
}
