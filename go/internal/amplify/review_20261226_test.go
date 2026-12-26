package amplify

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave-8 review (2026-12-26): identity labels carrying
// newer secret prefixes, credential pairs, comma-forged
// lists or dotless emails must never print verbatim.
func TestReviewIdentityLeaks(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("whsec_0123456789abcdef", "POST", "http://h.test/graphql", 200, batchBody(3, "{ me }")),
		ex("alice,bob", "POST", "http://h.test/graphql", 200, batchBody(3, "{ me }")),
		ex("password=hunter2secret", "POST", "http://h.test/graphql", 200, batchBody(3, "{ me }")),
		ex("alice@localhost", "POST", "http://h.test/graphql", 200, batchBody(3, "{ me }")),
		ex("npm_0123456789abcdef", "POST", "http://h.test/graphql", 200, batchBody(3, "{ me }")),
	})
	if len(entries) == 0 {
		t.Fatal("want batch entry")
	}
	for _, e := range entries {
		joined := strings.Join(e.Identities, " ") + " " + e.Detail()
		for _, leak := range []string{"whsec_", "npm_", "hunter2secret", "alice,bob", "alice@localhost"} {
			if strings.Contains(joined, leak) {
				t.Fatalf("leak %q in %q", leak, joined)
			}
		}
	}
}

// Math-bold identity twin must aggregate with the plain
// label, and a math-bold POST is still a mutating method
// for the REST array pack. Plain spellings are the
// positive control.
func TestReviewMathTwinAndMethod(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/graphql", 200, batchBody(3, "{ me }")),
		ex("𝐚lice", "POST", "http://h.test/graphql", 200, batchBody(3, "{ me }")),
		ex("alice", "𝐏𝐎𝐒𝐓", "http://h.test/api/bulk", 200, restPackBody(10, 0)),
	})
	var batch, pack *Entry
	for i := range entries {
		switch entries[i].Verdict {
		case VerdictBatchServed:
			batch = &entries[i]
		case VerdictRestArrayPack:
			pack = &entries[i]
		}
	}
	if batch == nil || len(batch.Identities) != 1 || batch.Hits != 2 {
		t.Fatalf("math twin split identity: %+v", entries)
	}
	if pack == nil || pack.Method != "POST" {
		t.Fatalf("math-bold POST rest pack missed: %+v", entries)
	}
}

// ID-shaped template segments must fold, not print.
func TestReviewTemplateSegments(t *testing.T) {
	for _, seg := range []string{"usr_41", "42.json", "doc-9", "-42", "alice@localhost"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "http://h.test/api/"+seg+"/graphql", 200, batchBody(3, "{ me }")),
		})
		if len(entries) == 0 {
			t.Fatalf("seg %s: no entry", seg)
		}
		if strings.Contains(entries[0].Template, seg) {
			t.Fatalf("segment %q leaked in template %q", seg, entries[0].Template)
		}
	}
	// Positive control: ordinary route words survive.
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://h.test/api/graphql", 200, batchBody(3, "{ me }")),
	})
	if len(entries) == 0 || entries[0].Template != "/api/graphql" {
		t.Fatalf("ordinary template broken: %+v", entries)
	}
}

// A hand-built entry must not claim a loud shape its own
// counts refute, print negative/duplicate counts, or
// leak a secret-shaped sensitive-field name.
func TestReviewHandBuiltDetail(t *testing.T) {
	e := Entry{Verdict: VerdictLargeBatch, Loud: true, MaxBatch: 1,
		Hits: -3, Identities: []string{"alice", "alice"}, Statuses: []int{200, 200}}
	d := e.Detail()
	if strings.Contains(d, "batch of up to 1") || strings.Contains(d, "-3") ||
		strings.Count(d, "alice") != 1 || strings.Contains(d, "200,200") {
		t.Fatalf("hand-built claim inflated: %s", d)
	}
	e2 := Entry{Verdict: VerdictSensitiveAlias, Loud: true, MaxSensitiveRepeats: 1,
		SensitiveField: "whsec_0123456789abcdef", Hits: 1,
		Identities: []string{"alice"}, Statuses: []int{200}}
	d2 := e2.Detail()
	if strings.Contains(d2, "whsec_") || strings.Contains(d2, "aliased up to 1") {
		t.Fatalf("hand-built sensitive claim leaked/inflated: %s", d2)
	}
	// Positive control: a genuine loud entry still claims.
	e3 := Entry{Verdict: VerdictLargeBatch, Loud: true, MaxBatch: 25,
		Hits: 2, Identities: []string{"alice"}, Statuses: []int{200}}
	if !strings.Contains(e3.Detail(), "batch of up to 25") {
		t.Fatalf("genuine claim lost: %s", e3.Detail())
	}
}
