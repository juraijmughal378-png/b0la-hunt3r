package differ

import (
	"strings"
	"testing"
)

// Week 5 profile tests (2026-12-22). Every "equal" case is a
// pair the legacy Diff reports as different (verified by probe
// before this file existed); every "different" case pins that a
// profile never masks object identity, private content, state,
// or a canary.

func TestProfileForContentType(t *testing.T) {
	cases := map[string]Profile{
		"":                                    ProfileAuto,
		"application/json":                    ProfileJSON,
		"application/json; charset=utf-8":     ProfileJSON,
		"Application/VND.Example+JSON":        ProfileJSON,
		"text/html; charset=utf-8":            ProfileHTML,
		"application/xhtml+xml":               ProfileHTML,
		"application/xml":                     ProfileXML,
		"text/xml":                            ProfileXML,
		"application/atom+xml; charset=utf-8": ProfileXML,
		"application/x-www-form-urlencoded":   ProfileForm,
		"text/plain":                          ProfileText,
		"text/csv; charset=utf-8":             ProfileText,
		"application/octet-stream":            ProfileAuto,
		"multipart/form-data; boundary=----x": ProfileAuto,
		"  application/json  ":                ProfileJSON,
	}
	for ct, want := range cases {
		if got := ProfileForContentType(ct); got != want {
			t.Errorf("ProfileForContentType(%q) = %q, want %q", ct, got, want)
		}
	}
}

func TestProfileAutoIsLegacyDiff(t *testing.T) {
	a := `{"id":42,"request_id":"aaa","ad":{"creative":"Shoes"}}`
	b := `{"id":42,"request_id":"bbb","ad":{"creative":"Cars"}}`
	if DiffAs(ProfileAuto, a, b).Equal != Diff(a, b).Equal {
		t.Fatal("ProfileAuto must be exactly the legacy Diff")
	}
	if Diff(a, b).Equal {
		t.Fatal("legacy Diff must still report request_id/ad rotation")
	}
	if NormalizeBodyAs(ProfileAuto, a) != NormalizeBody(a) {
		t.Fatal("ProfileAuto normalisation must be NormalizeBody")
	}
	if NormalizeBodyAs(Profile("bogus"), a) != NormalizeBody(a) {
		t.Fatal("unknown profile must fall back to legacy behaviour")
	}
}

func TestJSONProfileMasksRotation(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"request_id uuid",
			`{"id":42,"note":"private diary entry","request_id":"3f6b8f2e-1234-4a5b-9c8d-0123456789ab"}`,
			`{"id":42,"note":"private diary entry","request_id":"9c8d7e6f-5678-4b3a-a2b1-fedcba987654"}`},
		{"trace/correlation/span ids, camelCase",
			`{"id":42,"traceId":"abc123","correlation_id":"c1","span_id":"s1","x-request-id":"r1"}`,
			`{"id":42,"traceId":"def456","correlation_id":"c2","span_id":"s2","x-request-id":"r2"}`},
		{"server timing fields",
			`{"id":42,"server_time":1766390400,"duration_ms":12,"response_time":30}`,
			`{"id":42,"server_time":1766390460,"duration_ms":87,"response_time":41}`},
		{"ad slot container rotation",
			`{"id":42,"note":"private diary entry","ad":{"creative":"Shoes sale","slot":1}}`,
			`{"id":42,"note":"private diary entry","ad":{"creative":"Cars sale","slot":2}}`},
		{"advertisement array rotation",
			`{"id":42,"advertisements":[{"creative":"Shoes"}]}`,
			`{"id":42,"advertisements":[{"creative":"Cars"},{"creative":"Hats"}]}`},
		{"tracking parameters",
			`{"id":42,"utm_campaign":"spring","utm_source":"news","gclid":"AAA111","fbclid":"F1"}`,
			`{"id":42,"utm_campaign":"summer","utm_source":"search","gclid":"BBB222","fbclid":"F2"}`},
		{"base masks still apply (csrf + iso timestamp)",
			`{"id":42,"csrf_token":"tok111","served_at":"2026-12-22T10:00:00Z","request_id":"r1"}`,
			`{"id":42,"csrf_token":"tok222","served_at":"2026-12-22T10:05:00Z","request_id":"r2"}`},
	}
	for _, c := range equal {
		if got := DiffAs(ProfileJSON, c.a, c.b); !got.Equal {
			t.Errorf("%s: DiffAs(json) = %+v, want equal", c.name, got.Differences)
		}
		if Diff(c.a, c.b).Equal && !strings.Contains(c.name, "base masks") {
			t.Errorf("%s: legacy Diff already equal; case does not pin new masking", c.name)
		}
	}

	different := []struct{ name, a, b string }{
		{"object id still signal",
			`{"id":42,"request_id":"r1"}`, `{"id":43,"request_id":"r2"}`},
		{"owner_id still signal",
			`{"owner_id":"alice","request_id":"r1"}`, `{"owner_id":"bob","request_id":"r2"}`},
		{"private field still signal",
			`{"id":42,"note":"alice diary","ad":{"creative":"Shoes"}}`,
			`{"id":42,"note":"bob diary","ad":{"creative":"Cars"}}`},
		{"recommendations are content, not ads",
			`{"id":42,"recommendations":[1,2,3]}`, `{"id":42,"recommendations":[3,2,1]}`},
		{"sponsored flag is state",
			`{"id":42,"sponsored":true}`, `{"id":42,"sponsored":false}`},
		{"absent ad vs present ad",
			`{"id":42}`, `{"id":42,"ad":{"creative":"Shoes"}}`},
		{"null ad vs present ad",
			`{"id":42,"ad":null}`, `{"id":42,"ad":{"creative":"Shoes"}}`},
		{"empty request_id vs present",
			`{"id":42,"request_id":""}`, `{"id":42,"request_id":"r1"}`},
		{"timeout is content, not timing",
			`{"id":42,"timeout_ms":500}`, `{"id":42,"timeout_ms":900}`},
		{"canary inside ad container is preserved",
			`{"id":42,"ad":{"creative":"b0la-canary-0123456789abcdef0123456789abcdef"}}`,
			`{"id":42,"ad":{"creative":"Shoes sale"}}`},
	}
	for _, c := range different {
		if got := DiffAs(ProfileJSON, c.a, c.b); got.Equal {
			t.Errorf("%s: DiffAs(json) equal, want different", c.name)
		}
	}

	// Structural paths survive the profile.
	got := DiffAs(ProfileJSON,
		`{"id":42,"note":"alice","request_id":"r1"}`,
		`{"id":42,"note":"bob","request_id":"r2"}`)
	if got.Equal || len(got.Differences) != 1 || got.Differences[0].Path != "note" {
		t.Errorf("structural diff = %+v, want one diff at note", got)
	}
	// Placeholders name the class, values never leak.
	norm := NormalizeBodyAs(ProfileJSON,
		`{"request_id":"secret-ish-r1","ad":{"creative":"Shoes"},"gclid":"G1","duration_ms":5}`)
	for _, want := range []string{MaskRequestID, MaskAd, MaskTracking, MaskElapsed} {
		if !strings.Contains(norm, want) {
			t.Errorf("normalised %s missing placeholder %s", norm, want)
		}
	}
	for _, leak := range []string{"secret-ish-r1", "Shoes", "G1"} {
		if strings.Contains(norm, leak) {
			t.Errorf("normalised %s leaks %q", norm, leak)
		}
	}
}

func TestHTMLProfileMasksRotation(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"ad-slot div rotation",
			`<html><body><h1>Alice private page</h1><div class="ad-slot">Shoes sale now</div></body></html>`,
			`<html><body><h1>Alice private page</h1><div class="ad-slot">Cars sale now</div></body></html>`},
		{"doubleclick iframe + cache-buster",
			`<body>Alice private page content here<iframe src="https://googleads.g.doubleclick.net/pagead/ads?cb=111"></iframe></body>`,
			`<body>Alice private page content here<iframe src="https://googleads.g.doubleclick.net/pagead/ads?cb=222"></iframe></body>`},
		{"relative time",
			`<body>Alice posted this private note 2 minutes ago today</body>`,
			`<body>Alice posted this private note 3 minutes ago today</body>`},
		{"just now vs 1 minute ago",
			`<body>Alice posted this private note just now today</body>`,
			`<body>Alice posted this private note 1 minute ago today</body>`},
		{"generated duration",
			`<body>Alice private page content. Generated in 0.123 seconds</body>`,
			`<body>Alice private page content. Generated in 0.987 seconds</body>`},
		{"attribute order, name case, inter-tag whitespace",
			`<body><a href="/u/42" class="x">Alice private profile page</a></body>`,
			"<BODY>\n  <A CLASS=\"x\"   HREF=\"/u/42\">Alice private profile page</A>\n</BODY>"},
		{"asset cache-buster version",
			`<head><script src="/app.js?v=111"></script></head><body>Alice private</body>`,
			`<head><script src="/app.js?v=222"></script></head><body>Alice private</body>`},
		{"data-ad attributes",
			`<body>Alice private<ins class="adsbygoogle" data-ad-client="ca-pub-111" data-ad-slot="1"></ins></body>`,
			`<body>Alice private<ins class="adsbygoogle" data-ad-client="ca-pub-222" data-ad-slot="2"></ins></body>`},
		{"request id assignment",
			`<body>Alice private page <!-- request_id=abc123 --></body>`,
			`<body>Alice private page <!-- request_id=def456 --></body>`},
		{"csrf hidden input still masked (base)",
			`<form><input type="hidden" name="csrf_token" value="tok111">Alice private</form>`,
			`<form><input type="hidden" name="csrf_token" value="tok222">Alice private</form>`},
	}
	for _, c := range equal {
		if got := DiffAs(ProfileHTML, c.a, c.b); !got.Equal {
			t.Errorf("%s: DiffAs(html) = %+v\n a=%s\n b=%s", c.name, got.Differences,
				NormalizeBodyAs(ProfileHTML, c.a), NormalizeBodyAs(ProfileHTML, c.b))
		}
	}

	different := []struct{ name, a, b string }{
		{"private heading still signal",
			`<body><h1>Alice private page</h1><div class="ad-slot">Shoes</div></body>`,
			`<body><h1>Bob private page</h1><div class="ad-slot">Cars</div></body>`},
		{"object link still signal",
			`<body><a href="/u/42">Alice private profile</a></body>`,
			`<body><a href="/u/43">Alice private profile</a></body>`},
		{"page version parameter is content",
			`<body><a href="/report?v=1">Alice private report</a></body>`,
			`<body><a href="/report?v=2">Alice private report</a></body>`},
		{"bare duration config is content",
			`<body>Alice timeout is 500ms for this private page</body>`,
			`<body>Alice timeout is 900ms for this private page</body>`},
		{"absent ad slot vs present",
			`<body>Alice private page</body>`,
			`<body>Alice private page<div class="ad-slot">Shoes</div></body>`},
	}
	for _, c := range different {
		if got := DiffAs(ProfileHTML, c.a, c.b); got.Equal {
			t.Errorf("%s: DiffAs(html) equal, want different", c.name)
		}
	}
}

func TestXMLProfileMasksRotation(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"requestId + csrfToken leaves",
			`<resp><id>42</id><note>private diary</note><requestId>abc123</requestId><csrfToken>tok111</csrfToken></resp>`,
			`<resp><id>42</id><note>private diary</note><requestId>def456</requestId><csrfToken>tok222</csrfToken></resp>`},
		{"namespaced trace id + timestamp",
			`<resp><id>42</id><x:trace-id>abc</x:trace-id><timestamp>2026-12-22T10:00:00Z</timestamp></resp>`,
			`<resp><id>42</id><x:trace-id>def</x:trace-id><timestamp>2026-12-22T10:05:00Z</timestamp></resp>`},
		{"xml declaration + inter-tag whitespace",
			`<?xml version="1.0" encoding="UTF-8"?><resp><id>42</id><note>private</note></resp>`,
			"<?xml version=\"1.0\"?>\n<resp>\n  <id>42</id>\n  <note>private</note>\n</resp>"},
		{"ad leaf rotation",
			`<resp><id>42</id><note>private</note><ad>Shoes sale</ad></resp>`,
			`<resp><id>42</id><note>private</note><ad>Cars sale</ad></resp>`},
	}
	for _, c := range equal {
		if got := DiffAs(ProfileXML, c.a, c.b); !got.Equal {
			t.Errorf("%s: DiffAs(xml) = %+v\n a=%s\n b=%s", c.name, got.Differences,
				NormalizeBodyAs(ProfileXML, c.a), NormalizeBodyAs(ProfileXML, c.b))
		}
	}
	different := []struct{ name, a, b string }{
		{"object id still signal",
			`<resp><id>42</id><requestId>a</requestId></resp>`,
			`<resp><id>43</id><requestId>b</requestId></resp>`},
		{"uuid object id in element text is signal",
			`<resp><id>3f6b8f2e-1234-4a5b-9c8d-0123456789ab</id></resp>`,
			`<resp><id>9c8d7e6f-5678-4b3a-a2b1-fedcba987654</id></resp>`},
		{"mismatched closing tag is not masked",
			`<resp><id>42</id><requestId>abc</traceId></resp>`,
			`<resp><id>42</id><requestId>def</traceId></resp>`},
	}
	for _, c := range different {
		if got := DiffAs(ProfileXML, c.a, c.b); got.Equal {
			t.Errorf("%s: DiffAs(xml) equal, want different", c.name)
		}
	}
}

func TestFormProfileMasksRotation(t *testing.T) {
	equal := []struct{ name, a, b string }{
		{"csrf + timestamp + order",
			`id=42&note=private+diary&csrf_token=tok111&timestamp=1766390400`,
			`timestamp=1766390460&csrf_token=tok222&note=private+diary&id=42`},
		{"request id + tracking",
			`id=42&request_id=r1&utm_campaign=spring&gclid=G1`,
			`id=42&request_id=r2&utm_campaign=summer&gclid=G2`},
		{"plus vs percent-20 spelling",
			`id=42&note=private+diary`, `note=private%20diary&id=42`},
		{"duplicate key order",
			`id=42&tag=a&tag=b`, `tag=b&id=42&tag=a`},
	}
	for _, c := range equal {
		if got := DiffAs(ProfileForm, c.a, c.b); !got.Equal {
			t.Errorf("%s: DiffAs(form) = %+v\n a=%s\n b=%s", c.name, got.Differences,
				NormalizeBodyAs(ProfileForm, c.a), NormalizeBodyAs(ProfileForm, c.b))
		}
	}
	different := []struct{ name, a, b string }{
		{"object id still signal", `id=42&csrf_token=a`, `id=43&csrf_token=b`},
		{"bare key vs empty value", `id=42&flag`, `id=42&flag=`},
		{"empty csrf vs present csrf", `id=42&csrf_token=`, `id=42&csrf_token=tok`},
		{"private value still signal", `id=42&note=alice`, `id=42&note=bob`},
		{"duplicate multiplicity kept", `id=42&tag=a`, `id=42&tag=a&tag=a`},
	}
	for _, c := range different {
		if got := DiffAs(ProfileForm, c.a, c.b); got.Equal {
			t.Errorf("%s: DiffAs(form) equal, want different", c.name)
		}
	}
	if got := NormalizeBodyAs(ProfileForm, ""); got != "" {
		t.Errorf("empty form normalised to %q", got)
	}
}

func TestTextProfileAndContentTypeEntryPoints(t *testing.T) {
	a := "Alice private note, posted 2 minutes ago, request_id=abc123, generated in 12ms"
	b := "Alice private note, posted 5 minutes ago, request_id=def456, generated in 87ms"
	if !DiffAs(ProfileText, a, b).Equal {
		t.Errorf("text profile diff: a=%s b=%s",
			NormalizeBodyAs(ProfileText, a), NormalizeBodyAs(ProfileText, b))
	}
	if Diff(a, b).Equal {
		t.Error("legacy Diff already equal; case does not pin new masking")
	}
	// Content-Type entry points select the same profiles.
	if !DiffForContentType("application/json; charset=utf-8",
		`{"id":42,"request_id":"r1"}`, `{"id":42,"request_id":"r2"}`).Equal {
		t.Error("DiffForContentType(json) should mask request_id")
	}
	if NormalizeBodyForContentType("text/html", `<DIV CLASS="x">Alice</DIV>`) !=
		NormalizeBodyAs(ProfileHTML, `<DIV CLASS="x">Alice</DIV>`) {
		t.Error("NormalizeBodyForContentType(html) mismatch")
	}
	// Malformed bodies under a declared profile never panic and
	// stay deterministic.
	for _, profile := range []Profile{ProfileJSON, ProfileHTML, ProfileXML, ProfileForm, ProfileText} {
		for _, body := range []string{"", "<div class=", "{not json", "a=%zz&b", "<resp><id>", "\x00\xff<"} {
			first := NormalizeBodyAs(profile, body)
			if second := NormalizeBodyAs(profile, body); first != second {
				t.Errorf("profile %s body %q not deterministic: %q vs %q",
					profile, body, first, second)
			}
		}
	}
}
