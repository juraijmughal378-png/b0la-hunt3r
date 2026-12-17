package findingstore

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Hardening wave 27 (2026-12-17): Add/Load stored findings
// verbatim, so a raw canary marker in the title, URL or
// marker_sha256 field — or credentials in the URL — were
// persisted by Save and printed by consumers; duplicate
// JSON keys could silently wipe the store on Load; a nil
// store panicked on read paths.

const wave27Marker = "b0la-canary-0123456789abcdef0123456789abcdef"

func TestWave27StoredFindingNeverLeaksRawMarkerOrCredentials(t *testing.T) {
	s := New()
	f := base()
	f.Title = "leak " + wave27Marker
	f.URL = "https://bob:hunter2@api.example.com/api/orders/12345?m=" + wave27Marker
	f.MarkerSHA256 = wave27Marker // raw marker, not its hash
	if !s.Add(f) {
		t.Fatal("first Add should be new")
	}
	stored := s.All()[0]
	if stored.MarkerSHA256 != canary.Hash(wave27Marker) {
		t.Fatalf("raw marker not converted to hash: %q", stored.MarkerSHA256)
	}
	data, err := s.Save()
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{wave27Marker, "hunter2", "bob:"} {
		if strings.Contains(string(data), leak) {
			t.Fatalf("Save leaks %q: %s", leak, data)
		}
		if strings.Contains(stored.Title+stored.URL, leak) {
			t.Fatalf("stored finding leaks %q: %+v", leak, stored)
		}
	}
	// Dedupe identity is unchanged: the original finding and
	// a re-run of the same hole still match, before and
	// after a Save/Load round trip.
	if !s.Has(f) || s.Add(f) {
		t.Fatal("original finding no longer dedupes")
	}
	loaded := New()
	if err := loaded.Load(data); err != nil {
		t.Fatal(err)
	}
	if loaded.Add(f) {
		t.Fatal("reloaded store counts the same hole as new")
	}
}

func TestWave27LoadDuplicateAndCaseVariantKeysRejected(t *testing.T) {
	for _, data := range []string{
		`{"findings":[],"findings":[{"title":"x"}]}`,
		`{"findings":[{"title":"x","title":"y"}]}`,
		`{"FINDINGS":[]}`,
		`{"findings":[{"TITLE":"x"}]}`,
	} {
		s := New()
		s.Add(base())
		if err := s.Load([]byte(data)); err == nil {
			t.Errorf("Load(%s) accepted", data)
		}
		if s.Len() != 1 {
			t.Errorf("Load(%s) mutated store: Len=%d", data, s.Len())
		}
	}
}

func TestWave27TemplateURLPortAndUserinfoCanonical(t *testing.T) {
	cases := map[string]string{
		"https://h.test:0443/api/orders/123":           "https://h.test/api/orders/{id}",
		"http://h.test:080/api/orders/123":             "http://h.test/api/orders/{id}",
		"https://user:pass@h.test/api/orders/123":      "https://h.test/api/orders/{id}",
		"https://[2001:DB8::1]:443/api/orders/123":     "https://[2001:db8::1]/api/orders/{id}",
		"HTTPS://H.TEST/api/orders/123":                "https://h.test/api/orders/{id}",
		"https://h.test/api/orders/123?token=secret#x": "https://h.test/api/orders/{id}",
		"https://h.test:8443/api/orders/123":           "https://h.test:8443/api/orders/{id}",
	}
	for in, want := range cases {
		if got := TemplateURL(in); got != want {
			t.Errorf("TemplateURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWave27NilAndZeroStoreReads(t *testing.T) {
	var nilStore *Store
	if nilStore.Len() != 0 || len(nilStore.All()) != 0 || nilStore.Has(base()) {
		t.Fatal("nil store reads should be empty, not panic")
	}
	data, err := nilStore.Save()
	if err != nil || string(data) != `{"findings":[]}` {
		t.Fatalf("nil store Save = %s, %v", data, err)
	}
	// Empty finding: fingerprints deterministically and
	// dedupes against itself (pinned).
	var zero Store
	if !zero.Add(Finding{}) || zero.Add(Finding{}) || zero.Len() != 1 {
		t.Fatal("zero finding dedupe broken")
	}
	if Fingerprint(Finding{}) != Fingerprint(Finding{}) {
		t.Fatal("empty fingerprint not deterministic")
	}
}

func TestWave27SaveLoadSaveIdenticalAndBoundaryLookalikes(t *testing.T) {
	s := New()
	for _, owner := range []string{"3:abc;", "abc", "3:abc", "a;b:c"} {
		f := base()
		f.OwnerLabel = owner
		s.Add(f)
	}
	if s.Len() != 4 {
		t.Fatalf("length-prefix lookalike owners collided: Len=%d", s.Len())
	}
	data1, err := s.Save()
	if err != nil {
		t.Fatal(err)
	}
	loaded := New()
	if err := loaded.Load(data1); err != nil {
		t.Fatal(err)
	}
	data2, err := loaded.Save()
	if err != nil {
		t.Fatal(err)
	}
	if string(data1) != string(data2) {
		t.Fatalf("Save/Load/Save not identical:\n%s\n%s", data1, data2)
	}
	// Huge URL templates without blowing up and stays
	// distinct from a one-segment change.
	huge := "https://h.test/" + strings.Repeat("segment/", 20000) + "123"
	if TemplateURL(huge) == TemplateURL(huge+"4") && !strings.HasSuffix(TemplateURL(huge), "{id}") {
		t.Fatal("huge URL templating wrong")
	}
}
