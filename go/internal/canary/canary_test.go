package canary

import (
	"strings"
	"testing"
)

func TestMintValidUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		m, err := Mint()
		if err != nil {
			t.Fatal(err)
		}
		if !Valid(m) {
			t.Fatalf("minted marker not valid: %q", m)
		}
		if seen[m] {
			t.Fatalf("duplicate marker minted: %q", m)
		}
		seen[m] = true
	}
}

func TestValidRejects(t *testing.T) {
	for _, s := range []string{
		"", "b0la-canary-", "b0la-canary-xyz",
		"b0la-canary-" + strings.Repeat("A", 32),
		"b0la-canary-" + strings.Repeat("a", 31),
		"b0la-canary-" + strings.Repeat("a", 33),
		"canary-" + strings.Repeat("a", 32),
	} {
		if Valid(s) {
			t.Errorf("Valid(%q) = true, want false", s)
		}
	}
}

func TestHashStableAndNotRaw(t *testing.T) {
	m, _ := Mint()
	h := Hash(m)
	if len(h) != 64 || h != Hash(m) || strings.Contains(h, m) {
		t.Fatalf("bad hash %q", h)
	}
}

func TestFindMarkers(t *testing.T) {
	a, _ := Mint()
	b, _ := Mint()
	body := "x " + b + " y " + a + " z " + a + " b0la-canary-short"
	got := FindMarkers(body)
	if len(got) != 2 {
		t.Fatalf("FindMarkers = %v, want 2 markers", got)
	}
	if got[0] > got[1] {
		t.Fatalf("not sorted: %v", got)
	}
	if FindMarkers("nothing here") != nil {
		t.Fatal("expected nil for no markers")
	}
	// Marker split across truncation must not match.
	if got := FindMarkers(a[:len(a)-1]); len(got) != 0 {
		t.Fatalf("truncated marker matched: %v", got)
	}
}

func TestRegistryLifecycle(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	if r.Len() != 1 {
		t.Fatalf("Len = %d", r.Len())
	}
	// Plant: re-register same marker with object binding.
	c.ObjectID, c.SourceEndpoint = "note-1", "/api/notes/note-1"
	if err := r.Register(c); err != nil {
		t.Fatal(err)
	}
	owner, ok := r.OwnerOf(c.Marker)
	if !ok || owner != "alice" {
		t.Fatalf("OwnerOf = %q,%v", owner, ok)
	}
	if got, ok := r.Lookup(c.Marker); !ok || got.ObjectID != "note-1" {
		t.Fatalf("Lookup = %+v,%v", got, ok)
	}
	// Same marker, different owner: refused.
	if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "bob"}); err == nil {
		t.Fatal("reassigning marker to another owner must fail")
	}
	// Invalid marker / missing owner refused, raw marker not in error.
	if err := r.Register(Canary{Marker: "nope", OwnerLabel: "alice"}); err == nil {
		t.Fatal("invalid marker must fail")
	}
	m2, _ := Mint()
	if err := r.Register(Canary{Marker: m2}); err == nil {
		t.Fatal("missing owner must fail")
	}
	if _, err := r.MintFor(""); err == nil {
		t.Fatal("MintFor with empty owner must fail")
	}
	if len(r.ForOwner("alice")) != 1 || len(r.ForOwner("bob")) != 0 {
		t.Fatal("ForOwner wrong")
	}
	if len(r.All()) != 1 {
		t.Fatal("All wrong")
	}
	obj := c.OwnedObject()
	if !obj.HasCanary() || obj.OwnerLabel != "alice" || obj.ObjectID != "note-1" {
		t.Fatalf("OwnedObject = %+v", obj)
	}
	if !r.Remove(c.Marker) || r.Remove(c.Marker) {
		t.Fatal("Remove semantics wrong")
	}
	if _, ok := r.OwnerOf(c.Marker); ok {
		t.Fatal("removed marker still resolves")
	}
}

func FuzzFindMarkers(f *testing.F) {
	m, _ := Mint()
	f.Add("body " + m + " end")
	f.Add("b0la-canary-")
	f.Add("")
	f.Fuzz(func(t *testing.T, body string) {
		for _, got := range FindMarkers(body) {
			if !Valid(got) || !strings.Contains(body, got) {
				t.Fatalf("FindMarkers returned %q not valid/present", got)
			}
		}
	})
}
