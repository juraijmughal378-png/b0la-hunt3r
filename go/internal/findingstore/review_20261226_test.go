package findingstore

import (
	"strings"
	"testing"
)

// Wave-7 (2026-12-26): identity/class/method twins splitting
// one hole, secret prefixes at rest.
func TestReviewTwinsAndSecrets(t *testing.T) {
	base := Finding{Title: "note read", Class: "object_read",
		OwnerLabel: "alice", AccessedAs: "bob", Method: "GET",
		URL: "https://h.test/api/notes/42", Reportable: true}
	twins := []Finding{
		{Title: "x", Class: "object_read", OwnerLabel: "аlice", AccessedAs: "bob", Method: "GET", URL: "https://h.test/api/notes/43"},
		{Title: "x", Class: "object_read", OwnerLabel: "𝐚𝐥𝐢𝐜𝐞", AccessedAs: "bob", Method: "GET", URL: "https://h.test/api/notes/44"},
		{Title: "x", Class: "𝐨𝐛𝐣𝐞𝐜𝐭_𝐫𝐞𝐚𝐝", OwnerLabel: "alice", AccessedAs: "bob", Method: "𝐆𝐄𝐓", URL: "https://h.test/api/notes/45"},
	}
	for i, twin := range twins {
		if Fingerprint(twin) != Fingerprint(base) {
			t.Errorf("twin %d splits one hole into two findings", i)
		}
	}
	// Distinct identities still distinct (positive control).
	other := base
	other.OwnerLabel = "carol"
	if Fingerprint(other) == Fingerprint(base) {
		t.Error("distinct owner collapsed")
	}
	s := New()
	s.Add(Finding{Title: "leak whsec_9f8e7d6c5b4a3210fedc sk_live_9f8e7d6c5b4a3210 otp: 847291",
		Class: "object_read", OwnerLabel: "whsec_9f8e7d6c5b4a3210fedc",
		AccessedAs: "bob", Method: "GET", URL: "https://h.test/api/notes/42"})
	data, err := s.Save()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"whsec_9f8e7d6c5b4a3210fedc", "sk_live_9f8e7d6c5b4a3210", "847291"} {
		if strings.Contains(string(data), bad) {
			t.Errorf("store leaks %q\n%s", bad, data)
		}
	}
}
