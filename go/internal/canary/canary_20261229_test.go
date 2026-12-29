package canary

// Lane Q 2026-12-29: the marker's 32-hex body alone is
// the whole secret (the prefix is a public constant), but
// a binding field carrying just the hex body — contiguous
// or separator-split — was accepted by Register and
// printed by String/MarshalJSON, reconstructing the raw
// marker in every cleanup list. Also, a nil *Registry
// panicked in most methods while String/MarshalJSON
// already handled nil.

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLaneQ20261229HexBodyInBindingFieldRefusedAndMasked(t *testing.T) {
	marker := MarkerPrefix + "9f2c41aa07b34d5e8c1f6a2b3d4e5f60"
	body := marker[len(MarkerPrefix):]
	split := body[:8] + "-" + body[8:16] + "-" + body[16:24] + "-" + body[24:]

	for name, c := range map[string]Canary{
		"object id body":     {Marker: marker, OwnerLabel: "alice", ObjectID: body},
		"object id split":    {Marker: marker, OwnerLabel: "alice", ObjectID: split},
		"endpoint body":      {Marker: marker, OwnerLabel: "alice", SourceEndpoint: "GET https://a.example/notes/" + strings.ToUpper(body)},
		"owner body":         {Marker: marker, OwnerLabel: body},
		"object id embedded": {Marker: marker, OwnerLabel: "alice", ObjectID: "note-" + body + "-x"},
	} {
		if err := NewRegistry().Register(c); err == nil {
			t.Errorf("%s: Register accepted hex body in binding field", name)
		}
		if s := c.String(); strings.Contains(strings.ToLower(s), body) {
			t.Errorf("%s: String leaks hex body: %s", name, s)
		}
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(raw)), body) {
			t.Errorf("%s: MarshalJSON leaks hex body: %s", name, raw)
		}
	}

	// Positive controls: an unrelated 32-hex object id and
	// an ordinary binding still register and print.
	other := "0123456789abcdef0123456789abcdef"
	c := Canary{Marker: marker, OwnerLabel: "alice", ObjectID: other,
		SourceEndpoint: "GET https://a.example/notes/42"}
	if err := NewRegistry().Register(c); err != nil {
		t.Errorf("unrelated hex object id refused: %v", err)
	}
	if s := c.String(); !strings.Contains(s, other) {
		t.Errorf("unrelated hex object id not printed: %s", s)
	}
}

func TestLaneQ20261229NilRegistryDoesNotPanic(t *testing.T) {
	var r *Registry
	marker := MarkerPrefix + "9f2c41aa07b34d5e8c1f6a2b3d4e5f60"
	if _, ok := r.OwnerOf(marker); ok {
		t.Error("nil OwnerOf reported found")
	}
	if _, ok := r.Lookup(marker); ok {
		t.Error("nil Lookup reported found")
	}
	if got := r.ForOwner("alice"); len(got) != 0 {
		t.Errorf("nil ForOwner = %v", got)
	}
	if got := r.All(); len(got) != 0 {
		t.Errorf("nil All = %v", got)
	}
	if r.Remove(marker) {
		t.Error("nil Remove reported true")
	}
	if r.Len() != 0 {
		t.Errorf("nil Len = %d", r.Len())
	}
	if err := r.Register(Canary{Marker: marker, OwnerLabel: "alice"}); err == nil {
		t.Error("nil Register accepted")
	}
	if _, err := r.MintFor("alice"); err == nil {
		t.Error("nil MintFor accepted")
	}
	// Positive control: a real registry still works.
	live := NewRegistry()
	if err := live.Register(Canary{Marker: marker, OwnerLabel: "alice"}); err != nil {
		t.Fatal(err)
	}
	if owner, ok := live.OwnerOf(marker); !ok || owner != "alice" || live.Len() != 1 {
		t.Errorf("live registry broken: %q %v len %d", owner, ok, live.Len())
	}
}
