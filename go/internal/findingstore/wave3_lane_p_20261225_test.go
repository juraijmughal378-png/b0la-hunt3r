package findingstore

import (
	"strings"
	"testing"
)

// Wave3 lane P 2026-12-25: a candidate stored first
// buried a later reportable duplicate, and composite /
// colon-joined object ids split one hole into many
// findings.

func TestWave3LanePReportableUpgradeNotBuried(t *testing.T) {
	base := Finding{Title: "first", Class: "object_read",
		OwnerLabel: "alice", AccessedAs: "bob", Method: "GET",
		URL: "https://h.test/api/orders/1"}
	s := New()
	if !s.Add(base) { // candidate: Reportable=false
		t.Fatal("candidate add not new")
	}
	confirmed := base
	confirmed.Title = "second"
	confirmed.Reportable = true
	if s.Add(confirmed) {
		t.Fatal("duplicate reported as new")
	}
	all := s.All()
	if len(all) != 1 || !all[0].Reportable {
		t.Fatalf("reportable upgrade buried: %+v", all)
	}
	if all[0].Title != "first" {
		t.Fatalf("first evidence should win: %+v", all[0])
	}
	// Never downgrades.
	if s.Add(base) || !s.All()[0].Reportable {
		t.Fatalf("reportable downgraded: %+v", s.All())
	}

	// Same through Load with duplicate entries.
	doc := `{"findings":[` +
		`{"title":"a","class":"object_read","owner_label":"alice","accessed_as":"bob","method":"GET","url":"https://h.test/api/orders/1","marker_sha256":"","reportable":false},` +
		`{"title":"b","class":"object_read","owner_label":"alice","accessed_as":"bob","method":"GET","url":"https://h.test/api/orders/2","marker_sha256":"","reportable":true}]}`
	loaded := New()
	if err := loaded.Load([]byte(doc)); err != nil {
		t.Fatal(err)
	}
	if got := loaded.All(); len(got) != 1 || !got[0].Reportable || got[0].Title != "a" {
		t.Fatalf("load reportable upgrade buried: %+v", got)
	}
}

func TestWave3LanePCompositeAndColonIDsDedupe(t *testing.T) {
	base := Finding{Class: "object_read", OwnerLabel: "alice",
		AccessedAs: "bob", Method: "GET", Reportable: true}
	for _, pair := range [][2]string{
		{"https://h.test/api/orders/1-2", "https://h.test/api/orders/3-4"},
		{"https://h.test/api/orders/123_456", "https://h.test/api/orders/789_012"},
		{"https://h.test/api/files/1-2.pdf", "https://h.test/api/files/3-4.pdf"},
		{"https://h.test/api/orders/order:123", "https://h.test/api/orders/order:456"},
	} {
		a, b := base, base
		a.URL, b.URL = pair[0], pair[1]
		if Fingerprint(a) != Fingerprint(b) {
			t.Errorf("same hole split: %q -> %q vs %q -> %q",
				pair[0], TemplateURL(pair[0]), pair[1], TemplateURL(pair[1]))
		}
	}
	// Word components stay route vocabulary: distinct
	// routes must not collapse.
	for _, pair := range [][2]string{
		{"https://h.test/api/alpha-beta/orders/1", "https://h.test/api/gamma-delta/orders/1"},
		{"https://h.test/api/orders/order:123", "https://h.test/api/orders/invoice:123"},
	} {
		a, b := base, base
		a.URL, b.URL = pair[0], pair[1]
		if Fingerprint(a) == Fingerprint(b) {
			t.Errorf("distinct routes collapsed: %q vs %q", pair[0], pair[1])
		}
	}
	// A colon-joined secret token is hashed at rest.
	s := New()
	f := base
	f.URL = "https://h.test/api/orders/order:Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8"
	s.Add(f)
	if stored := s.All()[0].URL; strings.Contains(stored, "Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8") {
		t.Errorf("colon token stored verbatim: %q", stored)
	}
}
