package profilediff

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// Adapter tests (2026-12-22): profile selection from a
// headers map, verdict/profile/honesty-note assembly, and
// the unknown/missing-type fallback. The masking behaviour
// itself is differ's and is pinned in differ/profile_test.go;
// here each format case is a rotation pair the selected
// profile must call equal, plus a private-content pair it
// must still call different.

func checkResult(t *testing.T, name string, got Result, wantVerdict Verdict, wantProfile differ.Profile) {
	t.Helper()
	if got.Verdict != wantVerdict {
		t.Errorf("%s: verdict = %q, want %q (differences %+v)", name, got.Verdict, wantVerdict, got.Differences)
	}
	if got.Equal != (wantVerdict == VerdictEqual) {
		t.Errorf("%s: Equal = %v inconsistent with verdict %q", name, got.Equal, got.Verdict)
	}
	if got.Profile != wantProfile {
		t.Errorf("%s: profile = %q, want %q", name, got.Profile, wantProfile)
	}
	if !got.TriageOnly {
		t.Errorf("%s: TriageOnly = false, must always be true", name)
	}
	if got.HonestyNote != HonestyNote ||
		!strings.Contains(got.HonestyNote, "triage only") ||
		!strings.Contains(got.HonestyNote, "never proof") {
		t.Errorf("%s: honesty note = %q, want the triage-only/never-proof note", name, got.HonestyNote)
	}
	if got.DifferenceCount != len(got.Differences) {
		t.Errorf("%s: DifferenceCount = %d but %d differences", name, got.DifferenceCount, len(got.Differences))
	}
	if wantVerdict == VerdictEqual && len(got.Differences) != 0 {
		t.Errorf("%s: equal verdict with differences %+v", name, got.Differences)
	}
	if wantVerdict == VerdictDifferent && len(got.Differences) == 0 {
		t.Errorf("%s: different verdict with no differences", name)
	}
}

func TestCompareSelectsProfileFromHeaders(t *testing.T) {
	cases := []struct {
		name        string
		headers     map[string]string
		a, b        string
		wantVerdict Verdict
		wantProfile differ.Profile
	}{
		{"json rotation masked",
			map[string]string{"Content-Type": "application/json; charset=utf-8"},
			`{"id":42,"note":"private diary","request_id":"r1","ad":{"creative":"Shoes"}}`,
			`{"id":42,"note":"private diary","request_id":"r2","ad":{"creative":"Cars"}}`,
			VerdictEqual, differ.ProfileJSON},
		{"json private field still different",
			map[string]string{"content-type": "application/vnd.example+json"},
			`{"id":42,"note":"alice diary","request_id":"r1"}`,
			`{"id":42,"note":"bob diary","request_id":"r2"}`,
			VerdictDifferent, differ.ProfileJSON},
		{"html ad rotation masked",
			map[string]string{"CONTENT-TYPE": "text/html; charset=utf-8"},
			`<body><h1>Alice private page</h1><div class="ad-slot">Shoes sale</div></body>`,
			`<body><h1>Alice private page</h1><div class="ad-slot">Cars sale</div></body>`,
			VerdictEqual, differ.ProfileHTML},
		{"html private heading still different",
			map[string]string{"Content-Type": "text/html"},
			`<body><h1>Alice private page</h1><div class="ad-slot">Shoes</div></body>`,
			`<body><h1>Bob private page</h1><div class="ad-slot">Cars</div></body>`,
			VerdictDifferent, differ.ProfileHTML},
		{"xml request-id rotation masked",
			map[string]string{"Content-Type": "application/atom+xml; charset=utf-8"},
			`<resp><id>42</id><note>private diary</note><requestId>abc123</requestId></resp>`,
			`<resp><id>42</id><note>private diary</note><requestId>def456</requestId></resp>`,
			VerdictEqual, differ.ProfileXML},
		{"xml object id still different",
			map[string]string{"Content-Type": "text/xml"},
			`<resp><id>42</id><requestId>a</requestId></resp>`,
			`<resp><id>43</id><requestId>b</requestId></resp>`,
			VerdictDifferent, differ.ProfileXML},
		{"form csrf/order rotation masked",
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			`id=42&note=private+diary&csrf_token=tok111`,
			`csrf_token=tok222&note=private+diary&id=42`,
			VerdictEqual, differ.ProfileForm},
		{"form private value still different",
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			`id=42&note=alice&csrf_token=a`,
			`id=42&note=bob&csrf_token=b`,
			VerdictDifferent, differ.ProfileForm},
		{"text relative time masked",
			map[string]string{"Content-Type": "text/plain; charset=utf-8"},
			"Alice private note, posted 2 minutes ago, request_id=abc123",
			"Alice private note, posted 5 minutes ago, request_id=def456",
			VerdictEqual, differ.ProfileText},
		{"unknown type falls back to auto, rotation stays different",
			map[string]string{"Content-Type": "application/octet-stream"},
			`{"id":42,"request_id":"r1"}`,
			`{"id":42,"request_id":"r2"}`,
			VerdictDifferent, differ.ProfileAuto},
		{"missing header falls back to auto",
			map[string]string{"X-Request-Id": "r1"},
			`{"id":42,"note":"private diary"}`,
			`{"id":42,"note":"private diary"}`,
			VerdictEqual, differ.ProfileAuto},
		{"nil headers fall back to auto",
			nil,
			`{"id":42,"request_id":"r1"}`,
			`{"id":42,"request_id":"r2"}`,
			VerdictDifferent, differ.ProfileAuto},
		{"blank content-type falls back to auto",
			map[string]string{"Content-Type": "   "},
			"same body", "same body",
			VerdictEqual, differ.ProfileAuto},
	}
	for _, c := range cases {
		got := Compare(c.headers, c.a, c.b)
		checkResult(t, c.name, got, c.wantVerdict, c.wantProfile)
		// The adapter must agree with differ.DiffAs under the
		// profile it reports — it wraps, never re-decides.
		if want := differ.DiffAs(got.Profile, c.a, c.b); want.Equal != got.Equal {
			t.Errorf("%s: adapter Equal=%v but DiffAs(%s).Equal=%v",
				c.name, got.Equal, got.Profile, want.Equal)
		}
	}
}

func TestContentTypeDetection(t *testing.T) {
	if ct, ok := ContentType(map[string]string{"content-type": " text/html ; charset=utf-8 "}); !ok || ct != "text/html ; charset=utf-8" {
		t.Errorf("lowercase header: got %q, %v", ct, ok)
	}
	if _, ok := ContentType(map[string]string{"Accept": "application/json"}); ok {
		t.Error("Accept must not be mistaken for Content-Type")
	}
	if _, ok := ContentType(nil); ok {
		t.Error("nil headers must report no content type")
	}
	// Duplicate spellings: exact "Content-Type" wins,
	// deterministically, whatever the map order.
	dup := map[string]string{
		"content-type": "text/html",
		"Content-Type": "application/json",
		"CONTENT-TYPE": "text/xml",
	}
	for i := 0; i < 20; i++ {
		if ct, ok := ContentType(dup); !ok || ct != "application/json" {
			t.Fatalf("duplicate spellings: got %q, %v, want application/json", ct, ok)
		}
	}
	if got := ProfileForHeaders(map[string]string{"Content-Type": "application/json"}); got != differ.ProfileJSON {
		t.Errorf("ProfileForHeaders(json) = %q", got)
	}
	if got := ProfileForHeaders(nil); got != differ.ProfileAuto {
		t.Errorf("ProfileForHeaders(nil) = %q, want auto", got)
	}
	// Reported content type is the detected header value.
	got := Compare(map[string]string{"Content-Type": "application/json; charset=utf-8"}, `{"id":1}`, `{"id":1}`)
	if got.ContentType != "application/json; charset=utf-8" {
		t.Errorf("reported ContentType = %q", got.ContentType)
	}
}

func TestCompareResponsesContentTypeChange(t *testing.T) {
	jsonHeaders := map[string]string{"Content-Type": "application/json; charset=utf-8"}
	htmlHeaders := map[string]string{"content-type": "text/html"}

	// Same essence, different charset: profile still applies.
	got := CompareResponses(jsonHeaders,
		map[string]string{"Content-Type": "application/json"},
		`{"id":42,"request_id":"r1"}`, `{"id":42,"request_id":"r2"}`)
	checkResult(t, "same essence", got, VerdictEqual, differ.ProfileJSON)

	// One side missing the header: the other side's profile.
	got = CompareResponses(nil, jsonHeaders,
		`{"id":42,"request_id":"r1"}`, `{"id":42,"request_id":"r2"}`)
	checkResult(t, "one side missing", got, VerdictEqual, differ.ProfileJSON)

	// Neither side: auto.
	got = CompareResponses(nil, nil, "same", "same")
	checkResult(t, "neither side", got, VerdictEqual, differ.ProfileAuto)

	// Essence change: different even when bodies are identical,
	// with the type change named first and no single type/profile
	// claimed for the pair.
	got = CompareResponses(jsonHeaders, htmlHeaders, `{"id":42}`, `{"id":42}`)
	checkResult(t, "essence change, same body", got, VerdictDifferent, differ.ProfileAuto)
	if len(got.Differences) != 1 || got.Differences[0].Path != "$content-type" ||
		got.Differences[0].A != "application/json" || got.Differences[0].B != "text/html" {
		t.Errorf("essence change differences = %+v", got.Differences)
	}
	if got.ContentType != "" {
		t.Errorf("essence change ContentType = %q, want empty", got.ContentType)
	}

	// Essence change plus a body change the JSON profile would
	// have masked: auto comparison keeps it visible.
	got = CompareResponses(jsonHeaders, htmlHeaders,
		`{"id":42,"request_id":"r1"}`, `{"id":42,"request_id":"r2"}`)
	checkResult(t, "essence change + rotation", got, VerdictDifferent, differ.ProfileAuto)
	if len(got.Differences) != 2 || got.Differences[0].Path != "$content-type" {
		t.Errorf("essence change + rotation differences = %+v", got.Differences)
	}
}

func TestParseProfileAndCompareAs(t *testing.T) {
	for name, want := range map[string]differ.Profile{
		"": differ.ProfileAuto, "auto": differ.ProfileAuto,
		" JSON ": differ.ProfileJSON, "Html": differ.ProfileHTML,
		"xml": differ.ProfileXML, "form": differ.ProfileForm,
		"text": differ.ProfileText,
	} {
		if got, err := ParseProfile(name); err != nil || got != want {
			t.Errorf("ParseProfile(%q) = %q, %v; want %q", name, got, err, want)
		}
	}
	if _, err := ParseProfile("jsonn"); err == nil {
		t.Error("ParseProfile(jsonn) must error, not silently fall back")
	}

	// Explicit profile overrides header detection.
	got := CompareAs(differ.ProfileJSON,
		map[string]string{"Content-Type": "text/html"},
		`{"id":42,"request_id":"r1"}`, `{"id":42,"request_id":"r2"}`)
	checkResult(t, "explicit json over html header", got, VerdictEqual, differ.ProfileJSON)
	if got.ContentType != "text/html" {
		t.Errorf("explicit profile still reports detected type, got %q", got.ContentType)
	}

	// A bogus profile value reports auto, never the bogus name.
	got = CompareAs(differ.Profile("bogus"), nil,
		`{"id":42,"request_id":"r1"}`, `{"id":42,"request_id":"r2"}`)
	checkResult(t, "bogus profile", got, VerdictDifferent, differ.ProfileAuto)
}

func TestResultJSONShape(t *testing.T) {
	got := Compare(map[string]string{"Content-Type": "application/json"},
		`{"id":42,"note":"alice"}`, `{"id":42,"note":"bob"}`)
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]any{
		"verdict": "different", "equal": false, "profile": "json",
		"content_type": "application/json", "difference_count": float64(1),
		"triage_only": true, "honesty_note": HonestyNote,
	} {
		if decoded[key] != want {
			t.Errorf("json[%q] = %v, want %v (raw %s)", key, decoded[key], want, raw)
		}
	}
	diffs, ok := decoded["differences"].([]any)
	if !ok || len(diffs) != 1 {
		t.Fatalf("json differences = %v (raw %s)", decoded["differences"], raw)
	}
	if first, ok := diffs[0].(map[string]any); !ok || first["path"] != "note" || first["kind"] != "changed" {
		t.Errorf("json difference[0] = %v, want path=note kind=changed", diffs[0])
	}

	// Equal results marshal differences as [], never null, so a
	// CLI consumer needs no nil check.
	raw, err = json.Marshal(Compare(nil, "same", "same"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"differences":[]`) {
		t.Errorf("equal result json = %s, want empty differences array", raw)
	}
}
