package canary

import (
	"fmt"
	"strings"
	"testing"
)

// Hardening wave 27 (2026-12-17): partial re-registration
// erased the other half of the planted binding; format
// characters (bidi overrides, zero-width) in owner labels
// made visually identical owners distinct and could spoof
// report lines; ObjectID/SourceEndpoint had no control
// check at all, unlike the owner label.

func TestWave27PartialBindingPreserved(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	c.ObjectID, c.SourceEndpoint = "note-1", "/api/notes/note-1"
	if err := r.Register(c); err != nil {
		t.Fatal(err)
	}
	// Re-register naming only the object: endpoint must survive.
	if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "alice", ObjectID: "note-2"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Lookup(c.Marker); got.ObjectID != "note-2" || got.SourceEndpoint != "/api/notes/note-1" {
		t.Fatalf("endpoint erased by partial re-register: %+v", got)
	}
	// And vice versa.
	if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/notes/note-2"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Lookup(c.Marker); got.ObjectID != "note-2" || got.SourceEndpoint != "/api/notes/note-2" {
		t.Fatalf("object id erased by partial re-register: %+v", got)
	}
}

func TestWave27FormatCharsAndBindingControlsRejected(t *testing.T) {
	r := NewRegistry()
	for _, owner := range []string{
		"alice\u202ebob",         // bidi override: visual spoof
		"alice\u200b",            // zero-width: visually identical twin
		"alice\u2028bob",         // line separator: report line injection
		strings.Repeat("a", 300), // unbounded label
		"b0la-canary-0123456789abcdef0123456789abcdef", // raw marker as label
	} {
		if _, err := r.MintFor(owner); err == nil {
			t.Errorf("MintFor(owner %q) accepted", owner)
		}
	}
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Canary{
		{Marker: c.Marker, OwnerLabel: "alice", ObjectID: "note-1\nforged log line"},
		{Marker: c.Marker, OwnerLabel: "alice", SourceEndpoint: "/api/\u202eevil"},
		{Marker: c.Marker, OwnerLabel: "alice", ObjectID: strings.Repeat("x", 5000)},
	} {
		if err := r.Register(bad); err == nil {
			t.Errorf("Register(%+v) accepted", bad)
		}
	}
	// The good binding is untouched by the refused writes.
	if got, _ := r.Lookup(c.Marker); got.ObjectID != "" {
		t.Fatalf("refused register mutated record: %+v", got)
	}
	// Case-different labels stay distinct owners (pinned:
	// identity labels may be case-significant).
	m2, _ := Mint()
	if err := r.Register(Canary{Marker: m2, OwnerLabel: "Alice"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(Canary{Marker: m2, OwnerLabel: "alice"}); err == nil {
		t.Fatal("case-different owner accepted as same owner")
	}
}

func TestWave27FindMarkersSubstringSemanticsPinned(t *testing.T) {
	m, _ := Mint()
	// A marker followed by a hex char is still found: the
	// masking path (replay.MaskCanaries) depends on substring
	// matching to never leak a raw marker, and the exact
	// marker bytes are present in the body.
	for _, body := range []string{
		m, m + "a", "x" + m + "y", `{"note":"` + m + `"}`,
		"b0la-canary-" + m, m + m,
	} {
		got := FindMarkers(body)
		if len(got) != 1 || got[0] != m {
			t.Errorf("FindMarkers(%q) = %v, want [%s]", body, got, m)
		}
	}
	// Empty and prefix-only bodies find nothing.
	for _, body := range []string{"", MarkerPrefix, MarkerPrefix + strings.Repeat("a", 31)} {
		if got := FindMarkers(body); len(got) != 0 {
			t.Errorf("FindMarkers(%q) = %v, want none", body, got)
		}
	}
}

func TestWave27ErrorsNeverLeakRawMarker(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	err = r.Register(Canary{Marker: c.Marker, OwnerLabel: "bob"})
	if err == nil || strings.Contains(err.Error(), c.Marker) {
		t.Fatalf("reassignment error leaks raw marker: %v", err)
	}
	if !strings.Contains(err.Error(), Hash(c.Marker)) {
		t.Fatalf("reassignment error should name the hash: %v", err)
	}
	nearValid := c.Marker[:len(c.Marker)-1] + "g"
	err = r.Register(Canary{Marker: nearValid, OwnerLabel: "alice"})
	if err == nil || strings.Contains(err.Error(), nearValid) {
		t.Fatalf("invalid-marker error leaks raw value: %v", err)
	}
}

func TestWave27DeterministicListingAndMintShape(t *testing.T) {
	r := NewRegistry()
	var markers []string
	for i := 0; i < 50; i++ {
		c, err := r.MintFor(fmt.Sprintf("owner-%d", i%3))
		if err != nil {
			t.Fatal(err)
		}
		if len(c.Marker) != len(MarkerPrefix)+32 || !Valid(c.Marker) {
			t.Fatalf("minted marker shape wrong: %q", c.Marker)
		}
		markers = append(markers, c.Marker)
	}
	// Duplicate registration of the identical record is a no-op.
	first, _ := r.Lookup(markers[0])
	if err := r.Register(first); err != nil || r.Len() != 50 {
		t.Fatalf("idempotent re-register: err=%v Len=%d", err, r.Len())
	}
	all1, all2 := r.All(), r.All()
	if fmt.Sprint(all1) != fmt.Sprint(all2) {
		t.Fatal("All() not deterministic")
	}
	for i := 1; i < len(all1); i++ {
		if all1[i-1].Marker >= all1[i].Marker {
			t.Fatal("All() not sorted by marker")
		}
	}
	seen := map[string]bool{}
	for _, m := range markers {
		if seen[m] {
			t.Fatalf("duplicate mint %q", m)
		}
		seen[m] = true
	}
	if r.Remove("b0la-canary-" + strings.Repeat("0", 32)) {
		t.Fatal("Remove of unknown marker reported true")
	}
}
