package canary

import (
	"strings"
	"sync"
	"testing"
)

func TestWave54InvalidUTF8AndEndpointUserinfoRejected(t *testing.T) {
	r := NewRegistry()
	m, _ := Mint()
	if err := r.Register(Canary{Marker: m, OwnerLabel: "alice\xffbob"}); err == nil {
		t.Fatal("invalid UTF-8 owner label accepted")
	}
	err := r.Register(Canary{
		Marker: m, OwnerLabel: "alice", ObjectID: "42",
		SourceEndpoint: "https://user:PASSSECRET@app.example.test/x",
	})
	if err == nil {
		t.Fatal("endpoint with userinfo credentials accepted")
	}
	if strings.Contains(err.Error(), "PASSSECRET") {
		t.Fatalf("error leaks endpoint credential: %v", err)
	}
	if r.Len() != 0 {
		t.Fatalf("rejected registrations stored: %d", r.Len())
	}
}

func TestWave54OwnerWhitespaceFolding(t *testing.T) {
	r := NewRegistry()
	c, err := r.MintFor("alice  bob")
	if err != nil {
		t.Fatal(err)
	}
	if c.OwnerLabel != "alice bob" {
		t.Fatalf("owner label %q, want folded", c.OwnerLabel)
	}
	// The same owner spelled with ordinary spaces is the
	// same owner, not a reassignment.
	if err := r.Register(Canary{Marker: c.Marker, OwnerLabel: "alice  bob", ObjectID: "1"}); err != nil {
		t.Fatalf("same owner respelled refused: %v", err)
	}
	if got := r.ForOwner(" alice\tbob "); len(got) != 1 {
		t.Fatalf("ForOwner respelled = %v", got)
	}
}

func TestWave54ValidBoundariesPinned(t *testing.T) {
	m, _ := Mint()
	if !Valid(m) {
		t.Fatal("minted marker invalid")
	}
	for _, bad := range []string{
		m[:len(m)-1], m + "a", strings.ToUpper(m),
		MarkerPrefix + strings.Repeat("g", 32),
		MarkerPrefix + strings.Repeat("A", 32),
		" " + m, m + "\n", "",
	} {
		if Valid(bad) {
			t.Errorf("Valid(%q) = true", bad)
		}
	}
	// Uppercase lookalikes are not markers (pinned
	// wave-27 substring semantics are lowercase-only).
	if got := FindMarkers(strings.ToUpper(m)); len(got) != 0 {
		t.Errorf("uppercase marker found: %v", got)
	}
}

func TestWave54ConcurrentMintUnique(t *testing.T) {
	r := NewRegistry()
	var wg sync.WaitGroup
	markers := make(chan string, 1000)
	for w := 0; w < 20; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				c, err := r.MintFor("alice")
				if err != nil {
					t.Error(err)
					return
				}
				markers <- c.Marker
			}
		}()
	}
	wg.Wait()
	close(markers)
	seen := map[string]bool{}
	for m := range markers {
		if seen[m] {
			t.Fatalf("duplicate marker minted: %s", Hash(m))
		}
		seen[m] = true
	}
	if len(seen) != 1000 || r.Len() != 1000 {
		t.Fatalf("minted %d unique, registry %d", len(seen), r.Len())
	}
}

func TestWave54RemoveAndLookupExact(t *testing.T) {
	r := NewRegistry()
	c, _ := r.MintFor("alice")
	if _, ok := r.OwnerOf(" " + c.Marker + " "); ok {
		t.Fatal("padded marker lookup matched")
	}
	if r.Remove("b0la-canary-00000000000000000000000000000000") {
		t.Fatal("removing unknown marker reported true")
	}
	if !r.Remove(c.Marker) || r.Len() != 0 {
		t.Fatal("remove failed")
	}
	if _, ok := r.Lookup(c.Marker); ok {
		t.Fatal("removed marker still lookupable")
	}
}
