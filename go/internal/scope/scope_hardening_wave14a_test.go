package scope

import "testing"

// Wave 14A: Clone is the allowlist snapshot engines own
// at construction; it must be independent in both
// directions and fail closed on nil/empty.
func TestWave14ACloneSnapshot(t *testing.T) {
	orig := NewScope("127.0.0.1")
	clone := orig.Clone()
	orig.AllowedHosts["evil.example"] = true
	if _, err := clone.Check("http://evil.example/x"); err == nil {
		t.Fatal("widening the original widened the clone")
	}
	clone.AllowedHosts["other.example"] = true
	if _, err := orig.Check("http://other.example/x"); err == nil {
		t.Fatal("widening the clone widened the original")
	}
	if _, err := clone.Check("http://127.0.0.1/x"); err != nil {
		t.Fatalf("clone lost allowlisted host: %v", err)
	}
	var nilScope *Scope
	if nilScope.Clone() != nil {
		t.Fatal("nil Clone must stay nil (Check refuses on nil)")
	}
	if _, err := NewScope().Clone().Check("http://127.0.0.1/x"); err == nil {
		t.Fatal("empty clone approved a target")
	}
	// A hand-built Scope with a nil map clones to a
	// usable empty allowlist, not a panic on write.
	hand := (&Scope{}).Clone()
	hand.AllowedHosts["127.0.0.1"] = true
	if _, err := hand.Check("http://127.0.0.1/x"); err != nil {
		t.Fatalf("hand-built clone unusable: %v", err)
	}
}
