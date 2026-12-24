package differ

import "testing"

// Lane F (2026-12-23): a bogus Content-Type essence must
// not select a masking profile on a suffix/prefix alone,
// and the perf gates added beside it must not change
// masking outcomes.

func TestLaneFProfileForContentTypeBogusEssence(t *testing.T) {
	for _, ct := range []string{
		"application/+json", "text/+json", "/+json", "+json",
		"foo/+xml", "application/+xml", "text/", "text",
		"application/json/extra", "application//json",
		"application /json", "application/json x",
		"text/*", "*/*",
	} {
		if got := ProfileForContentType(ct); got != ProfileAuto {
			t.Errorf("ProfileForContentType(%q)=%q, want auto", ct, got)
		}
	}
	for ct, want := range map[string]Profile{
		"application/json":                  ProfileJSON,
		"application/vnd.api+json":          ProfileJSON,
		"model/gltf+json":                   ProfileJSON,
		"application/atom+xml":              ProfileXML,
		"application/xhtml+xml":             ProfileHTML,
		"text/html; charset=utf-8":          ProfileHTML,
		"text/plain":                        ProfileText,
		"application/x-www-form-urlencoded": ProfileForm,
		"application/octet-stream":          ProfileAuto,
	} {
		if got := ProfileForContentType(ct); got != want {
			t.Errorf("ProfileForContentType(%q)=%q, want %q", ct, got, want)
		}
	}
	// The bogus type must not mask a rotating request ID
	// into equality: under auto it stays a difference.
	a := `{"id":42,"request_id":"req-aaa"}`
	b := `{"id":42,"request_id":"req-bbb"}`
	if res := DiffForContentType("application/+json", a, b); res.Equal {
		t.Error("bogus +json essence masked request_id into equality")
	}
	if res := DiffForContentType("application/json", a, b); !res.Equal {
		t.Errorf("real JSON profile should mask request_id, got %+v", res.Differences)
	}
}

func TestLaneFDiffAsJSONOneSideInvalid(t *testing.T) {
	jsonBody := `{"id":42,"request_id":"req-aaa"}`
	if res := DiffAs(ProfileJSON, jsonBody, "not json at all"); res.Equal {
		t.Error("JSON vs non-JSON reported equal")
	}
	if res := DiffAs(ProfileJSON, "not json at all", jsonBody); res.Equal {
		t.Error("non-JSON vs JSON reported equal")
	}
	if res := DiffAs(ProfileJSON, "same text", "same text"); !res.Equal {
		t.Error("identical non-JSON sides under JSON profile reported different")
	}
	// A parsed side compared against its own normalised
	// rendering as text: the rendering is what the
	// fallthrough compares, unchanged by the reuse.
	rendered := NormalizeBodyAs(ProfileJSON, jsonBody)
	if res := DiffAs(ProfileJSON, jsonBody, rendered); !res.Equal {
		t.Errorf("JSON body vs its normalised rendering reported different: %+v",
			res.Differences)
	}
}

func TestLaneFBearerGateFoldVariants(t *testing.T) {
	// ſ folds with s under RE2 (?i): "Baſic <cred>" is a
	// Basic credential and must still mask through the
	// containsFold gate.
	a := `{"note":"Baſic fixture-credential-aaa"}`
	b := `{"note":"Baſic fixture-credential-bbb"}`
	if res := Diff(a, b); !res.Equal {
		t.Errorf("fold-variant Basic credential not masked: %+v", res.Differences)
	}
	c := `{"note":"Bearer fixture-credential-aaa"}`
	d := `{"note":"Bearer fixture-credential-bbb"}`
	if res := Diff(c, d); !res.Equal {
		t.Errorf("Bearer credential not masked: %+v", res.Differences)
	}
	// Plain prose with neither word is untouched content.
	e := `{"note":"post number one with some body text"}`
	f := `{"note":"post number two with some body text"}`
	if res := Diff(e, f); res.Equal {
		t.Error("plain differing prose reported equal")
	}
}

func TestLaneFNormalizeMapKeysUnique(t *testing.T) {
	_ = NormalizeValue(map[string]any{
		"id": 42, "title": "post", "view_count": 7,
	})
	if rendered := NormalizeBody(`{"view_count":7,"id":42,"title":"post"}`); rendered == "" {
		t.Fatal("empty rendering")
	}
	// Duplicate keys in a parsed object emit once.
	a := Diff(`{"id":42,"id":42,"title":"x"}`, `{"title":"x","id":42}`)
	if !a.Equal {
		t.Errorf("duplicate-key object vs single-key reported different: %+v",
			a.Differences)
	}
}

// 100KB JSON diff: the large-body scaling fixture from
// TestHardeningLargeBodyPerformance, as a benchmark so
// allocs/op regressions are visible without timing noise.
func BenchmarkLaneFDiffLargeBody(b *testing.B) {
	a, c := largeBody(100_000, 0), largeBody(100_000, 1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Diff(a, c)
	}
}
