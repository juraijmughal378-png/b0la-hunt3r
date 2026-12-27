package actionlevel

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 3 hardening (2026-12-20): nested-parent object
// identity, refused touches fabricating cross-identity
// writes, header/duplicate method-override tunnelling,
// encoded path separators, prefixed-ID spelling variants,
// origin separation in records, Detail injection.
// Synthetic exchanges only — no lab, no network.

func wave3Only(t *testing.T, families []Family) Family {
	t.Helper()
	if len(families) != 1 {
		t.Fatalf("want 1 family, got %d: %+v", len(families), families)
	}
	return families[0]
}

// /users/1/documents/9 and /users/2/documents/9 are different
// objects: keying on the last ID alone fabricated a
// cross-identity write. Same parent, same document still
// crosses.
func TestWave3NestedParentObjectIdentity(t *testing.T) {
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/1/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/users/2/documents/9", 200),
	}))
	if f.Objects != 2 || f.CrossWrites != 0 || f.Verdict != VerdictOwnOnly {
		t.Fatalf("different parents = %+v, want 2 objects, own-only", f)
	}
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/users/01/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/users/1/documents/09", 200),
	}))
	if f.Objects != 1 || f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("same nested object = %+v, want 1 object, cross succeeded", f)
	}
}

// A cleanly refused touch is evidence the object is not that
// identity's: it must not make the owner's successful write
// read as cross-identity. The refused cross attempt itself
// still counts against the identity that was served.
func TestWave3RefusedTouchDoesNotFabricateCross(t *testing.T) {
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "GET", "http://lab/api/documents/9", 403),
		ex("alice", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.CrossWrites != 0 || f.Verdict != VerdictOwnOnly {
		t.Fatalf("owner write after refused probe = %+v, want own-only", f)
	}
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 403),
		ex("alice", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.CrossWrites != 1 || f.CrossWriteRefusals != 1 || f.CrossWriteSuccesses != 0 ||
		f.Verdict != VerdictCrossWriteRefused {
		t.Fatalf("refused attacker + owner write = %+v, want refused verdict", f)
	}
	// Review 2026-12-27: an inconclusive 500 touch is
	// not ownership evidence and no longer crosses.
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 500),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.Verdict == VerdictCrossWriteSucceeded {
		t.Fatalf("inconclusive other touch = %+v, want not cross succeeded", f)
	}
}

// Method-override tunnelling via header, and duplicate
// override parameters, must not hide a state-changing verb.
func TestWave3MethodOverrideHeaderAndDuplicates(t *testing.T) {
	header := ex("bob", "GET", "http://lab/api/documents/9", 200)
	header.RequestHeaders = []models.HeaderRecord{
		{Name: "x-http-method-override", Present: true, Value: "DELETE"},
	}
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		header,
	}))
	if f.Verdict != VerdictCrossWriteSucceeded || len(f.Verbs) != 1 || f.Verbs[0].Verb != "DELETE" {
		t.Fatalf("header override = %+v, want cross DELETE", f)
	}
	for _, tc := range []struct{ name, url, body string }{
		{"dup query", "http://lab/api/documents/9?_method=GET&_method=DELETE", ""},
		{"both spellings", "http://lab/api/documents/9?method_override=GET&_method=PATCH", ""},
		{"dup form", "http://lab/api/documents/9", "_method=GET&_method=DELETE"},
		{"dup json", "http://lab/api/documents/9", `{"_method":"GET","_method":"DELETE"}`},
	} {
		write := ex("bob", "POST", tc.url, 200)
		write.RequestBody = tc.body
		f = wave3Only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/documents/9", 200),
			write,
		}))
		if f.CrossWriteSuccesses != 1 || len(f.Verbs) != 1 ||
			(f.Verbs[0].Verb != "DELETE" && f.Verbs[0].Verb != "PATCH") {
			t.Errorf("%s = %+v, want tunnelled write verb recorded", tc.name, f)
		}
	}
	// Safe-only override still changes nothing.
	safe := ex("bob", "GET", "http://lab/api/documents/9?_method=GET", 200)
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9", 200),
		safe,
	}))
	if f.Writes != 0 || f.Verdict != VerdictUnexercised {
		t.Fatalf("safe override = %+v, want unexercised", f)
	}
}

// Encoded separators are segment data, not route structure;
// encoded digits still name the same object.
func TestWave3EncodedSeparatorsNotStructure(t *testing.T) {
	for _, url := range []string{
		"http://lab/api/documents%2F9",
		"http://lab/api/documents/9%3Bfoo",
		"http://lab/api/documents/9%2Fshare",
	} {
		families := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/documents/9", 200),
			ex("bob", "PUT", url, 200),
		})
		for _, f := range families {
			if f.CrossWrites != 0 {
				t.Errorf("%s fabricated a cross write: %+v", url, f)
			}
		}
	}
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/%39", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.Objects != 1 || f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("encoded digit = %+v, want same object cross", f)
	}
	// A literal matrix parameter still drops.
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/9;jsessionid=abc", 200),
		ex("bob", "PUT", "http://lab/api/documents/9", 200),
	}))
	if f.Objects != 1 || f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("matrix param = %+v, want same object cross", f)
	}
}

// Prefixed-ID case/separator spellings and oversized hex
// leading zeros name one object.
func TestWave3PrefixedAndHexIDSpellings(t *testing.T) {
	f := wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/USR_41", 200),
		ex("bob", "PUT", "http://lab/api/documents/usr-41", 200),
	}))
	if f.Objects != 1 || f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("prefixed spellings = %+v, want one object cross", f)
	}
	f = wave3Only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/documents/0x00000000000000000000000000000000000000ff", 200),
		ex("bob", "PUT", "http://lab/api/documents/0xFF", 200),
	}))
	if f.Objects != 1 || f.Verdict != VerdictCrossWriteSucceeded {
		t.Fatalf("hex spellings = %+v, want one object cross", f)
	}
}

// Same template on different origins: records carry their
// origin, sort deterministically by it, and Detail names it.
func TestWave3OriginRecordedAndSorted(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "http://b.lab/api/documents/9", 200),
		ex("alice", "GET", "http://a.lab/api/documents/9", 200),
		ex("alice", "GET", "http://c.lab/api/documents/9", 200),
	})
	if len(families) != 3 {
		t.Fatalf("families = %+v, want 3", families)
	}
	want := []string{"http://a.lab", "http://b.lab", "http://c.lab"}
	for i, origin := range want {
		if families[i].Origin != origin {
			t.Fatalf("families[%d].Origin = %q, want %q (all: %+v)", i, families[i].Origin, origin, families)
		}
		if !strings.Contains(families[i].Detail(), origin+"/api/documents/{id}") {
			t.Errorf("Detail does not name origin: %q", families[i].Detail())
		}
	}
}

// A hand-built Family cannot inject lines or leak a secret
// shape through Detail.
func TestWave3DetailInjectionSafe(t *testing.T) {
	f := Family{
		Origin:   "http://lab\nFAKE",
		Template: "/api/documents/{id}\nFAKE LINE ghp_0123456789abcdef",
		Verdict:  VerdictOwnOnly,
		Writes:   1,
		Verbs:    []VerbStat{{Verb: "PUT\nINJECTED"}, {Verb: "delete"}},
	}
	detail := f.Detail()
	if strings.Contains(detail, "\n") || strings.Contains(detail, "ghp_") ||
		strings.Contains(detail, "INJECTED") {
		t.Fatalf("Detail injection/leak: %q", detail)
	}
	if !strings.Contains(detail, "DELETE") {
		t.Fatalf("Detail lost the real verb: %q", detail)
	}
}
