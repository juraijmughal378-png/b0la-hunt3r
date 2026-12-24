package differ

import (
	"reflect"
	"strings"
	"testing"
)

var fuzzProfiles = []Profile{
	ProfileAuto, ProfileJSON, ProfileHTML,
	ProfileXML, ProfileForm, ProfileText,
}

// FuzzDiffAsProfiles (fuzz wave 2, 2026-12-22): arbitrary
// profile names and bodies must never crash the profile
// normalisers. Invariants: normalisation and diffing are
// deterministic, DiffAs is reflexive and symmetric in
// Equal, Equal agrees with an empty difference list, an
// unrecognised profile is exactly the legacy auto
// behaviour, and a canary marker appended to a body
// survives normalisation (and breaks equality) under
// every profile — masking must never erase proof material.
func FuzzDiffAsProfiles(f *testing.F) {
	seeds := []struct{ profile, a, b string }{
		{"json", `{"id":42,"request_id":"r1","ad":{"creative":"Shoes"},"utm_source":"x"}`,
			`{"id":42,"request_id":"r2","ad":{"creative":"Cars"},"utm_source":"y"}`},
		{"json", `{"id":42,"note":"alice diary"}`, `{"id":42,"note":"bob diary"}`},
		{"html", `<DIV ID="x" CLASS="ad-slot">Shoes</DIV><p>Alice</p>`,
			`<div class="ad-slot" id="x">Cars</div><p>Alice</p>`},
		{"html", "<!-- request_id=abc --><p>2 minutes ago</p>", "<!-- request_id=def --><p>5 minutes ago</p>"},
		{"xml", `<resp><id>42</id><requestId>a</requestId><csrfToken>x</csrfToken></resp>`,
			`<resp><id>42</id><requestId>b</requestId><csrfToken>y</csrfToken></resp>`},
		{"form", "id=42&csrf_token=aaa&utm_source=x&note=diary",
			"note=diary&utm_source=y&csrf_token=bbb&id=42"},
		{"text", "generated in 0.123 seconds, request_id=abc, /a.js?cb=1",
			"generated in 9.9 seconds, request_id=def, /a.js?cb=2"},
		{"auto", `{"id":42,"request_id":"r1"}`, `{"id":42,"request_id":"r2"}`},
		{"bogus", "same body", "same body"},
		{"", "", ""},
		{"json", `{"ad":{"x":"b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}`, `{"ad":{"x":"other"}}`},
		{"xml", `<resp><ad>b0la-canary-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</ad></resp>`, `<resp><ad>x</ad></resp>`},
	}
	for _, s := range seeds {
		f.Add(s.profile, s.a, s.b)
	}

	f.Fuzz(func(t *testing.T, profile, a, b string) {
		if len(profile) > 64 || len(a) > 1024 || len(b) > 1024 {
			return // keep execs cheap; bodies are response-sized in use
		}
		p := Profile(profile)
		normalised := NormalizeBodyAs(p, a)
		got := DiffAs(p, a, b)
		if got.Equal != (len(got.Differences) == 0) {
			t.Fatalf("DiffAs(%q) Equal=%v with differences %+v", profile, got.Equal, got.Differences)
		}
		if self := DiffAs(p, a, a); !self.Equal {
			t.Fatalf("DiffAs(%q, a, a) not equal: %+v (a=%q)", profile, self, a)
		}
		if swapped := DiffAs(p, b, a); swapped.Equal != got.Equal {
			t.Fatalf("DiffAs(%q) not symmetric: %+v vs %+v", profile, got, swapped)
		}
		known := false
		for _, k := range fuzzProfiles {
			if p == k {
				known = true
			}
		}
		if !known || p == ProfileAuto {
			if normalised != NormalizeBody(a) {
				t.Fatalf("profile %q normalised differently from auto:\n%q\n%q",
					profile, normalised, NormalizeBody(a))
			}
			if legacy := Diff(a, b); !reflect.DeepEqual(got, legacy) {
				t.Fatalf("profile %q diffed differently from Diff:\n%+v\n%+v", profile, got, legacy)
			}
		}
		// Canary preservation under the fuzzed profile;
		// the seeds carry every profile name, so each
		// profile's canary path is in the corpus. (An
		// earlier all-profiles loop made each exec so
		// expensive that fuzz minimisation starved the
		// exec count; determinism is pinned by the
		// reflexivity/symmetry checks above instead of
		// repeat calls.)
		const marker = "b0la-canary-0123456789abcdef0123456789abcdef"
		if out := NormalizeBodyAs(p, a+" "+marker); !strings.Contains(out, marker) {
			t.Fatalf("canary erased by profile %q: a=%q normalised=%q", p, a, out)
		}
		if res := DiffAs(p, a, a+" "+marker); res.Equal {
			t.Fatalf("canary masked into equality by profile %q: a=%q", p, a)
		}
	})
}

// FuzzProfileForContentType (fuzz wave 2, 2026-12-22):
// arbitrary Content-Type values map to a known profile,
// deterministically, with parameters ignored and
// structured-syntax suffixes honoured in the documented
// precedence (xhtml+xml is HTML, not XML; text/html is
// HTML, not text; an unrecognised type is auto, never a
// guess at a stricter profile).
func FuzzProfileForContentType(f *testing.F) {
	for _, seed := range []string{
		"application/json", "application/json; charset=utf-8",
		"application/vnd.example+json", "text/html",
		"application/xhtml+xml", "application/atom+xml",
		"text/xml", "application/x-www-form-urlencoded",
		"text/plain; charset=utf-8", "application/octet-stream",
		"", "  ", "APPLICATION/JSON", "text/x+json",
		"application/json;charset", ";charset=utf-8",
	} {
		f.Add(seed, `{"id":42,"request_id":"r1"}`)
	}

	f.Fuzz(func(t *testing.T, contentType, body string) {
		if len(contentType) > 256 || len(body) > 1024 {
			return
		}
		got := ProfileForContentType(contentType)
		known := false
		for _, k := range fuzzProfiles {
			if got == k {
				known = true
			}
		}
		if !known {
			t.Fatalf("ProfileForContentType(%q) = unknown %q", contentType, got)
		}
		if repeat := ProfileForContentType(contentType); repeat != got {
			t.Fatalf("ProfileForContentType(%q) not deterministic: %q vs %q", contentType, got, repeat)
		}
		essence := strings.ToLower(strings.TrimSpace(contentType))
		if i := strings.IndexByte(essence, ';'); i >= 0 {
			essence = strings.TrimSpace(essence[:i])
		}
		// Lane F: the essence must be a restricted-name
		// token/token pair before any suffix/prefix rule
		// applies; a bogus essence ("+xml", "text/+json",
		// "text/*") is auto, never a masking profile.
		typ, subtype, found := strings.Cut(essence, "/")
		restricted := func(s string) bool {
			if s == "" || len(s) > 127 {
				return false
			}
			for i := 0; i < len(s); i++ {
				c := s[i]
				alnum := 'a' <= c && c <= 'z' || '0' <= c && c <= '9'
				if i == 0 && !alnum {
					return false
				}
				if !alnum && !strings.ContainsRune("!#$&^_.+-", rune(c)) {
					return false
				}
			}
			return true
		}
		var want Profile
		switch {
		case !found || !restricted(typ) || !restricted(subtype):
			want = ProfileAuto
		case essence == "application/json" ||
			strings.HasSuffix(subtype, "+json") && len(subtype) > len("+json"):
			want = ProfileJSON
		case essence == "text/html" || essence == "application/xhtml+xml":
			want = ProfileHTML
		case essence == "application/xml" || essence == "text/xml" ||
			strings.HasSuffix(subtype, "+xml") && len(subtype) > len("+xml"):
			want = ProfileXML
		case essence == "application/x-www-form-urlencoded":
			want = ProfileForm
		case typ == "text":
			want = ProfileText
		default:
			want = ProfileAuto
		}
		if got != want {
			t.Fatalf("ProfileForContentType(%q) = %q, want %q", contentType, got, want)
		}
		if byType, byProfile := NormalizeBodyForContentType(contentType, body),
			NormalizeBodyAs(got, body); byType != byProfile {
			t.Fatalf("NormalizeBodyForContentType(%q) disagrees with profile %q:\n%q\n%q",
				contentType, got, byType, byProfile)
		}
		if byType, byProfile := DiffForContentType(contentType, body, body),
			DiffAs(got, body, body); !reflect.DeepEqual(byType, byProfile) {
			t.Fatalf("DiffForContentType(%q) disagrees with profile %q:\n%+v\n%+v",
				contentType, got, byType, byProfile)
		}
	})
}

// Regression (fuzz wave 2, 2026-12-22): DiffAs(ProfileAuto)
// and DiffAs(unknown) documented "exactly Diff" but returned
// one root difference instead of Diff's structural paths —
// the fuzzer's first failing input was profile "0",
// a=`{}`, b=`{"":""}` (kept in
// testdata/fuzz/FuzzDiffAsProfiles/). Equal agreed; the
// reported differences did not, so profilediff's auto
// fallback lost every path.
func TestDiffAsAutoAndUnknownAreExactlyLegacyDiff(t *testing.T) {
	pairs := [][2]string{
		{`{}`, `{"":""}`},
		{`{"id":42,"owner":{"note":"alice"}}`, `{"id":42,"owner":{"note":"bob"}}`},
		{`{"id":42}`, `{"id":42}`},
		{"plain text a", "plain text b"},
	}
	for _, pair := range pairs {
		want := Diff(pair[0], pair[1])
		for _, p := range []Profile{ProfileAuto, Profile("0"), Profile("bogus"), Profile("")} {
			if got := DiffAs(p, pair[0], pair[1]); !reflect.DeepEqual(got, want) {
				t.Errorf("DiffAs(%q, %q, %q) = %+v, want exactly Diff %+v",
					p, pair[0], pair[1], got, want)
			}
		}
	}
	// The structural path itself, not just equality with Diff.
	got := DiffAs(ProfileAuto, `{"owner":{"note":"alice"}}`, `{"owner":{"note":"bob"}}`)
	if len(got.Differences) != 1 || got.Differences[0].Path != "owner.note" {
		t.Fatalf("auto profile must report structural paths, got %+v", got.Differences)
	}
}
