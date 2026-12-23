package tenantid

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave5A: exponents at the int64 edge must neither panic
// (overflow in the plain-decimal expansion) nor split one
// numeric tenant into two spellings.
func TestWave5AExponentInt64EdgeBounded(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200,
			`{"tenant_id":1e9223372036854775807}`),
		ex("alice", "POST", "http://lab/api/p", 200,
			`{"tenant_id":10e9223372036854775806}`),
	}))
	if e.Verdict != VerdictClientSupplied || e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want one numeric tenant", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200,
			`{"tenant_id":1e-9223372036854775808}`),
		ex("alice", "POST", "http://lab/api/p", 200,
			`{"tenant_id":0.1e-9223372036854775807}`),
	}))
	if e.Verdict != VerdictClientSupplied || e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want one numeric tenant", e)
	}
}

// Wave5A: uppercase homoglyphs fold like lowercase ones —
// in field names and in identity labels — so neither can
// dodge detection or the varies verdict.
func TestWave5AUppercaseHomoglyphFolding(t *testing.T) {
	// T + Cyrillic capital IE + NANT_ID.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?T\u0415NANT_ID=1", 200, ""),
		ex("alice", "GET", "http://lab/api/p?T\u0415NANT_ID=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want varies", e)
	}
	// Cyrillic capital A + LICE is alice.
	e = only(t, Analyze([]models.Exchange{
		ex("\u0410LICE", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries || len(e.Identities) != 1 {
		t.Fatalf("entry = %+v, want varies for one identity", e)
	}
}

// Wave5A: the same path on two hosts is two applications;
// one identity sending tenant 1 to A and tenant 2 to B is
// not client-chosen tenant context on either. Loopback
// spellings of one host still merge.
func TestWave5ACrossHostNotMerged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://a.example.test/api/p?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://b.example.test/api/p?tenant_id=2", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v, want 2 (one per host)", entries)
	}
	for _, e := range entries {
		if e.Verdict != VerdictClientSupplied {
			t.Fatalf("entry = %+v, want client_supplied per host", e)
		}
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://127.1/api/p?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://localhost/api/p?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want varies on one loopback host", e)
	}
}

// Wave5A: hand-built Detail fields are scrubbed, and
// secret/email-shaped identity labels never print in
// Identities/DistinctByID (distinct labels stay distinct).
func TestWave5ADetailScrubbedIdentityRedacted(t *testing.T) {
	d := Entry{
		Template: "/api/p?password=hunter2value\nFAKE-LINE",
		Field:    "tenant_id=hunter2value",
		Location: "query\nFAKE-LINE", MaxDistinct: 2,
		Verdict: VerdictVaries,
	}.Detail()
	if strings.Contains(d, "hunter2value") || strings.Contains(d, "FAKE-LINE") ||
		strings.Contains(d, "\n") {
		t.Fatalf("detail leaks hand-built fields: %q", d)
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice@example.test", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
		ex("gh"+"p_fakefakefake", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
	}))
	if len(e.Identities) != 2 || len(e.DistinctByID) != 2 {
		t.Fatalf("entry = %+v, want 2 distinct redacted identities", e)
	}
	for _, id := range e.Identities {
		if strings.Contains(id, "@") || strings.Contains(id, "gh"+"p_") {
			t.Fatalf("identity label printed verbatim: %q", id)
		}
	}
	for id := range e.DistinctByID {
		if strings.Contains(id, "@") || strings.Contains(id, "gh"+"p_") {
			t.Fatalf("distinct key printed verbatim: %q", id)
		}
	}
}

// Wave5A: browser URL spellings (tab stripped, backslashes
// for a special scheme) still inventory the query tenant
// under the plain template.
func TestWave5ABrowserURLSpellings(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/projects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/proj\tects?tenant_id=2", 200, ""),
		ex("alice", "GET", `http:\\lab\api\projects?tenant_id=3`, 200, ""),
	}))
	if e.Template != "/api/projects" || e.MaxDistinct != 3 ||
		e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want /api/projects varies x3", e)
	}
}
