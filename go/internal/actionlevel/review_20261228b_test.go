package actionlevel

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 second pass (wave AE): named-value
// parent identity pooling distinct tenants into one
// object, and hand-built Detail printing a credential
// pair segment the Analyze path redacts.

func TestReview20261228bNamedValueParentsAreDistinctObjects(t *testing.T) {
	// tenant=acme/docs/9 and tenant=globex/docs/9 are
	// different objects: the template folds the value to
	// tenant={redacted} and the object tuple carried only
	// "9", so bob's write under globex fabricated a
	// cross-identity success on alice's acme object.
	f := h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/orgs/tenant=acme/docs/9", 200),
		h19Ex("bob", "PUT", "http://lab/orgs/tenant=globex/docs/9", 200),
	}))
	if f.Verdict == VerdictCrossWriteSucceeded || f.Objects != 2 ||
		f.CrossWrites != 0 {
		t.Fatalf("distinct tenant= parents pooled into one object: %+v", f)
	}
	if strings.Contains(f.Template, "acme") ||
		strings.Contains(f.Template, "globex") {
		t.Fatalf("tenant value printed in template: %q", f.Template)
	}
	// Positive control: the same tenant= parent is one
	// object and the cross write still reports.
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/orgs/tenant=acme/docs/9", 200),
		h19Ex("bob", "PUT", "http://lab/orgs/tenant=acme/docs/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || f.Objects != 1 {
		t.Fatalf("same tenant= cross write missed: %+v", f)
	}
	// Positive control: a credential pair parent is not
	// object identity — rotating the session value must
	// not split one object and hide the cross write.
	f = h19Only(t, Analyze([]models.Exchange{
		h19Ex("alice", "GET", "http://lab/orgs/session=aaa111/docs/9", 200),
		h19Ex("bob", "PUT", "http://lab/orgs/session=bbb222/docs/9", 200),
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || f.Objects != 1 {
		t.Fatalf("session pair split one object: %+v", f)
	}
}

func TestReview20261228bDetailCredentialPairSegment(t *testing.T) {
	// Analyze redacts a password=/token= segment in the
	// template; a hand-built Family carrying one must not
	// print the value through Detail (the first pass
	// re-folded only ID-shaped segments).
	for _, seg := range []string{
		"password=hunter2value", "token=abc123value",
		"api_key=zzz999value",
	} {
		f := Family{
			Template: "/api/" + seg + "/docs/{id}",
			Verdict:  VerdictOwnOnly, Writes: 1,
		}
		d := f.Detail()
		value := seg[strings.Index(seg, "=")+1:]
		if strings.Contains(d, value) {
			t.Fatalf("hand-built Detail leaked %q: %s", seg, d)
		}
	}
	// Positive control: an ordinary template still prints
	// verbatim with its placeholder.
	f := Family{Template: "/api/docs/{id}", Origin: "https://lab.example.test",
		Verdict: VerdictOwnOnly, Writes: 1}
	if d := f.Detail(); !strings.Contains(d,
		"https://lab.example.test/api/docs/{id}") {
		t.Fatalf("ordinary Detail suppressed: %s", d)
	}
}
