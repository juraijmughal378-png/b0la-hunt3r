package actionlevel

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane T adversarial review, 2026-12-23.

// POST to a read-like custom action (export/download/
// search/...) counted as a cross-identity write — the
// loudest verdict fabricated from a download. share and
// other state-changing actions stay writes.
func TestLaneTReadLikePostActions(t *testing.T) {
	for _, act := range []string{
		"export", "download", "search", "preview",
		"validate", "check", "quote", "estimate",
	} {
		f := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/docs/9", 200),
			ex("bob", "POST", "http://lab/docs/9/"+act, 200),
		}))
		if f.Writes != 0 || f.Reads != 2 || f.CrossWrites != 0 ||
			f.Verdict != VerdictUnexercised {
			t.Errorf("POST /%s counted as write: %+v", act, f)
		}
	}
	// Colon custom-method spelling of the same read.
	f := hardeningOnly(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/docs/9", 200),
		ex("bob", "POST", "http://lab/docs/9:export", 200),
	}))
	if f.Writes != 0 || f.Verdict != VerdictUnexercised {
		t.Fatalf("POST :export counted as write: %+v", f)
	}
	// share/cancel stay writes; PUT to an export action
	// is still a write verb.
	for _, tc := range []struct{ method, url string }{
		{"POST", "http://lab/docs/9/share"},
		{"POST", "http://lab/docs/9/cancel"},
		{"PUT", "http://lab/docs/9/export"},
		{"DELETE", "http://lab/docs/9/download"},
	} {
		f := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/docs/9", 200),
			ex("bob", tc.method, tc.url, 200),
		}))
		if f.Verdict != VerdictCrossWriteSucceeded || f.CrossWriteSuccesses != 1 {
			t.Errorf("%s %s no longer a cross write: %+v", tc.method, tc.url, f)
		}
	}
}

// A token-shaped subdomain printed verbatim in Origin.
func TestLaneTOriginTokenLabelRedacted(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "PUT", "https://Ab3dEf6hIjKlMnOpQrStUv.example.com/docs/9", 200),
		ex("bob", "PUT", "https://Zy9xWv8uTs7rQp6oNm5lKj.example.com/docs/9", 200),
	})
	if len(families) != 2 {
		t.Fatalf("token subdomains merged: %+v", families)
	}
	for _, f := range families {
		if f.Origin != "https://{redacted}.example.com" ||
			strings.Contains(f.Detail(), "Ab3dEf6h") ||
			strings.Contains(f.Detail(), "Zy9xWv8u") {
			t.Fatalf("token subdomain leaked: %+v %q", f, f.Detail())
		}
		if f.CrossWrites != 0 {
			t.Fatalf("cross fabricated across token subdomains: %+v", f)
		}
	}
}

// id=1001-style segments name their object; the write was
// invisible, and the value must never print.
func TestLaneTIDValueObject(t *testing.T) {
	for _, seg := range []string{"id=1001", "order_id=1001", "userId=1001"} {
		f := hardeningOnly(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/docs/"+seg, 200),
			ex("bob", "PUT", "http://lab/docs/"+seg, 200),
		}))
		if f.Template != "/docs/{id}" || f.Verdict != VerdictCrossWriteSucceeded {
			t.Errorf("%s family wrong: %+v", seg, f)
		}
		if strings.Contains(f.Template+f.Detail(), "1001") {
			t.Errorf("%s value leaked: %+v", seg, f)
		}
	}
	// A non-ID name proves no object, however ID-shaped
	// its value; a secret name never becomes a family.
	for _, seg := range []string{"valid=1001", "access_token=1001", "session=1001"} {
		if families := Analyze([]models.Exchange{
			ex("alice", "PUT", "http://lab/docs/"+seg, 200),
		}); len(families) != 0 {
			t.Errorf("%s fabricated a family: %+v", seg, families)
		}
	}
}
