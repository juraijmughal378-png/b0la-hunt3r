package canary

import (
	"strings"
	"sync"
	"testing"
)

// Hardening wave 15 (2026-12-16): registry boundary shapes.
// A zero-value Registry panicked on Register (nil map), an
// owner label's surrounding whitespace made the same owner
// two different owners, and re-registering the unplanted
// mint record erased the planted object binding the cleanup
// list depends on.

func TestHardeningZeroValueRegistryAndOwnerNormalisation(t *testing.T) {
	var r Registry // zero value, no NewRegistry
	c, err := r.MintFor("  alice\t")
	if err != nil {
		t.Fatalf("zero-value MintFor: %v", err)
	}
	if c.OwnerLabel != "alice" {
		t.Fatalf("owner label not normalised: %q", c.OwnerLabel)
	}
	if owner, ok := r.OwnerOf(c.Marker); !ok || owner != "alice" {
		t.Fatalf("OwnerOf = %q,%v", owner, ok)
	}
	if len(r.ForOwner("alice")) != 1 || len(r.ForOwner(" alice ")) != 1 {
		t.Fatal("ForOwner must match the normalised label")
	}
	// Same owner with different padding is the same owner,
	// not a reassignment error.
	planted := Canary{Marker: c.Marker, OwnerLabel: "alice ",
		ObjectID: "note-1", SourceEndpoint: "/api/notes/note-1"}
	if err := r.Register(planted); err != nil {
		t.Fatalf("re-register padded same owner: %v", err)
	}
	// Re-registering the bare mint record must not erase the
	// planted binding (cleanup would lose the object).
	if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "alice"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := r.Lookup(c.Marker); got.ObjectID != "note-1" ||
		got.SourceEndpoint != "/api/notes/note-1" {
		t.Fatalf("planted binding erased by bare re-register: %+v", got)
	}
	// A genuinely different owner is still refused, and a
	// control character in a label (log/report injection)
	// is refused; a unicode label is fine.
	if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "bob"}); err == nil {
		t.Fatal("reassignment to bob accepted")
	}
	m2, _ := Mint()
	if err := r.Register(Canary{Marker: m2, OwnerLabel: "alice\nbob"}); err == nil {
		t.Fatal("owner label with newline accepted")
	}
	if _, err := r.MintFor("álïce-用户"); err != nil {
		t.Fatalf("unicode owner rejected: %v", err)
	}
}

func TestHardeningFindMarkersHugeUnicodeAndLookalikes(t *testing.T) {
	m, _ := Mint()
	// Huge body, unicode and invalid UTF-8 around the marker,
	// marker duplicated and at the exact end.
	body := strings.Repeat("é用\xff b0la-canary-short ", 50000) + m + " " + m
	got := FindMarkers(body)
	if len(got) != 1 || got[0] != m {
		t.Fatalf("FindMarkers(huge) = %v, want [%s]", got, m)
	}
	// Lookalikes must not match: fullwidth hex, uppercase hex,
	// a nested prefix with no valid tail.
	for _, s := range []string{
		"b0la-canary-" + strings.Repeat("ａ", 32),
		"b0la-canary-" + strings.Repeat("A", 32),
		"b0la-canary-b0la-canary-short",
		"B0LA-CANARY-" + strings.Repeat("a", 32),
	} {
		if got := FindMarkers(s); len(got) != 0 {
			t.Errorf("FindMarkers(%q) = %v, want none", s, got)
		}
	}
	// A valid marker nested after a bare prefix still matches.
	if got := FindMarkers("b0la-canary-" + m); len(got) != 1 || got[0] != m {
		t.Fatalf("nested marker = %v", got)
	}
}

func TestHardeningRegistryConcurrentUse(t *testing.T) {
	var r Registry
	var wg sync.WaitGroup
	for w := 0; w < 16; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				c, err := r.MintFor("alice")
				if err != nil {
					t.Error(err)
					return
				}
				_ = r.All()
				_, _ = r.OwnerOf(c.Marker)
				r.Remove(c.Marker)
			}
		}()
	}
	wg.Wait()
	if r.Len() != 0 {
		t.Fatalf("Len = %d after removing all", r.Len())
	}
}
