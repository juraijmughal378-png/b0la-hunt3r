package profilediff

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/differ"
)

// FuzzCompare (fuzz wave 2, 2026-12-22): arbitrary
// Content-Type and bodies must never crash Compare.
// Invariants: verdict/Equal/difference-count agree,
// TriageOnly and the honesty note always travel with the
// result, the reported profile is a known one, comparison
// is reflexive and symmetric, an unknown
// CompareAs profile falls back to auto (never reported
// verbatim), and a canary marker appended to one side is
// never masked into equality under any detected profile.
func FuzzCompare(f *testing.F) {
	seeds := []struct{ contentType, a, b string }{
		{"application/json; charset=utf-8",
			`{"id":42,"note":"private diary","request_id":"r1","ad":{"creative":"Shoes"}}`,
			`{"id":42,"note":"private diary","request_id":"r2","ad":{"creative":"Cars"}}`},
		{"application/vnd.example+json", `{"id":42,"note":"alice"}`, `{"id":42,"note":"bob"}`},
		{"text/html", `<body><h1>Alice</h1><div class="ad-slot">Shoes</div></body>`,
			`<body><h1>Alice</h1><div class="ad-slot">Cars</div></body>`},
		{"application/atom+xml", `<resp><id>42</id><requestId>a</requestId></resp>`,
			`<resp><id>42</id><requestId>b</requestId></resp>`},
		{"application/x-www-form-urlencoded", "id=42&csrf_token=aaa&note=diary",
			"note=diary&csrf_token=bbb&id=42"},
		{"text/plain", "posted 2 minutes ago, request_id=abc", "posted 5 minutes ago, request_id=def"},
		{"application/octet-stream", `{"id":42,"request_id":"r1"}`, `{"id":42,"request_id":"r2"}`},
		{"", "", ""},
		{"  ", "same", "same"},
		{"text/html", "<!-- unterminated", "<!-- unterminated"},
		{"application/json", `{"ad":{"x":"b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, `{"ad":{"x":"other"}}`},
	}
	for _, s := range seeds {
		f.Add(s.contentType, s.a, s.b)
	}

	f.Fuzz(func(t *testing.T, contentType, a, b string) {
		if len(contentType) > 256 || len(a) > 1024 || len(b) > 1024 {
			return // keep execs cheap; bodies are response-sized in use
		}
		headers := map[string]string{"Content-Type": contentType}
		got := Compare(headers, a, b)

		if !got.TriageOnly || got.HonestyNote != HonestyNote {
			t.Fatalf("triage discipline dropped: %+v", got)
		}
		if got.Equal != (got.Verdict == VerdictEqual) {
			t.Fatalf("Equal=%v but verdict=%q", got.Equal, got.Verdict)
		}
		if got.Verdict != VerdictEqual && got.Verdict != VerdictDifferent {
			t.Fatalf("unknown verdict %q", got.Verdict)
		}
		if got.DifferenceCount != len(got.Differences) {
			t.Fatalf("DifferenceCount=%d, %d differences", got.DifferenceCount, len(got.Differences))
		}
		if got.Equal != (len(got.Differences) == 0) {
			t.Fatalf("Equal=%v with differences %+v", got.Equal, got.Differences)
		}
		switch got.Profile {
		case differ.ProfileAuto, differ.ProfileJSON, differ.ProfileHTML,
			differ.ProfileXML, differ.ProfileForm, differ.ProfileText:
		default:
			t.Fatalf("unknown profile reported: %q", got.Profile)
		}
		// Reporting is sanitised (waves 3B/13A): a bogus
		// essence or a credential-bearing parameter is
		// never republished, so the reported type is the
		// sanitised form, not the trimmed raw header.
		// (Lane F: this oracle still expected the raw
		// value and failed on contentType "0".)
		if want := sanitizeContentType(contentType); got.ContentType != want {
			t.Fatalf("ContentType=%q, want sanitised %q", got.ContentType, want)
		}
		if strings.Contains(contentType, "token=") &&
			strings.Contains(got.ContentType, "token=") {
			t.Fatalf("credential parameter republished: %q", got.ContentType)
		}
		if headers["Content-Type"] != contentType || len(headers) != 1 {
			t.Fatalf("headers mutated: %v", headers)
		}
		if self := Compare(headers, a, a); !self.Equal {
			t.Fatalf("Compare(a,a) not equal under %q: %+v", contentType, self)
		}
		if swapped := Compare(headers, b, a); swapped.Equal != got.Equal ||
			swapped.DifferenceCount != got.DifferenceCount {
			t.Fatalf("Compare not symmetric: %+v vs %+v", got, swapped)
		}
		// An unrecognised explicit profile is auto, in
		// behaviour and in what is reported.
		bogus := CompareAs(differ.Profile(contentType), headers, a, b)
		switch differ.Profile(contentType) {
		case differ.ProfileJSON, differ.ProfileHTML, differ.ProfileXML,
			differ.ProfileForm, differ.ProfileText:
			if bogus.Profile != differ.Profile(contentType) {
				t.Fatalf("recognised profile %q reported as %q", contentType, bogus.Profile)
			}
		default:
			if bogus.Profile != differ.ProfileAuto {
				t.Fatalf("unknown profile %q reported as %q, want auto", contentType, bogus.Profile)
			}
			if auto := CompareAs(differ.ProfileAuto, headers, a, b); bogus.Equal != auto.Equal {
				t.Fatalf("unknown profile did not behave as auto:\n%+v\n%+v", bogus, auto)
			}
		}
		// A canary marker on one side only is proof
		// material: no profile may mask it into equality.
		const marker = "b0la-canary-0123456789abcdef0123456789abcdef"
		if withMarker := Compare(headers, a, a+" "+marker); withMarker.Equal {
			t.Fatalf("canary masked into equality under %q (profile %q), a=%q",
				contentType, withMarker.Profile, a)
		}
	})
}
