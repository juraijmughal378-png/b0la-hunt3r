package tenantid

// Hardening 2026-12-19: tenant-isolation signal FP/FN and
// leakage. Unknown identities must not fabricate the
// varies verdict, field-spelling alternation must not dodge
// it, obfuscated field names / identity labels / template
// segments must fold like the rest of the tool, and
// array/bracket/matrix/BOM carriers must be inventoried.

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestH19UnknownIdentityCannotFabricateVaries(t *testing.T) {
	// Two unlabelled exchanges are not "one identity sent
	// two distinct values" — they may be two different
	// unauthenticated clients. Aggregating them under ""
	// fabricates the varies verdict.
	e := only(t, Analyze([]models.Exchange{
		ex("", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
		ex("  ", "GET", "http://lab/api/p?tenant_id=2", 200, ""),
		ex("\u200b", "GET", "http://lab/api/p?tenant_id=3", 403, ""),
	}))
	if e.Verdict != VerdictClientSupplied {
		t.Fatalf("entry = %+v, want client-supplied, not fabricated varies", e)
	}
	if e.Hits != 3 || e.Successes != 2 || e.Refusals != 1 {
		t.Fatalf("entry = %+v, want hits/outcomes still counted", e)
	}
	if len(e.Identities) != 0 {
		t.Fatalf("identities = %q, want none", e.Identities)
	}
	if _, ok := e.DistinctByID[""]; ok || len(e.DistinctByID) != 0 {
		t.Fatalf("distinct = %v, want no empty-identity bucket", e.DistinctByID)
	}
	// A known identity alongside unknown traffic still
	// drives the verdict on its own values only.
	e = only(t, Analyze([]models.Exchange{
		ex("", "GET", "http://lab/api/p?tenant_id=9", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=2", 200, ""),
	}))
	if e.Verdict != VerdictVaries || e.MaxDistinct != 2 {
		t.Fatalf("entry = %+v, want alice-driven varies", e)
	}
}

func TestH19FieldSpellingAlternationCannotDodgeVaries(t *testing.T) {
	// tenant_id and tenantId are the same field
	// (normaliseField says they compare equal); alternating
	// spellings must not split the entry and hide that one
	// identity sent two distinct tenant values.
	for _, pair := range [][2]string{
		{"tenant_id=1", "tenantId=2"},
		{"Tenant-ID=1", "TENANT_ID=2"},
		{"org_id=1", "orgId=2"},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/p?"+pair[0], 200, ""),
			ex("alice", "GET", "http://lab/api/p?"+pair[1], 200, ""),
		}))
		if e.Verdict != VerdictVaries || e.MaxDistinct != 2 || e.Hits != 2 {
			t.Fatalf("%v: entry = %+v, want one varies entry", pair, e)
		}
	}
	// Body spellings in one object likewise.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200,
			`{"tenant_id": "1", "tenantId": "2"}`),
	}))
	if e.Verdict != VerdictVaries || e.Hits != 2 {
		t.Fatalf("entry = %+v, want body varies across spellings", e)
	}
	// Deterministic regardless of spelling order.
	a := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenantId=2", 200, ""),
	})
	b := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenantId=2", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
	})
	if !reflect.DeepEqual(a, b) {
		t.Fatalf("spelling order changed result:\n%+v\n%+v", a, b)
	}
}

func TestH19ObfuscatedFieldNamesDetected(t *testing.T) {
	// Padded, dotted, spaced, fullwidth, zero-width and
	// homoglyph field names are the same tenant field a
	// lenient server binder would accept; missing them is
	// a false negative on client-chosen tenant context.
	names := []string{
		" tenant_id ", "tenant.id", "tenant id", "tenant__id",
		"ｔｅｎａｎｔ_id", "tenant\u200b_id", "tenant\u2066_id",
		"аccount_id", // Cyrillic а
		"org\u00ad_id",
	}
	for _, name := range names {
		if !isTenantField(name) {
			t.Fatalf("isTenantField(%q) = false, want true", name)
		}
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/api/p", 200,
				fmt.Sprintf(`{%q: "v1"}`, name)),
		})
		if len(entries) != 1 || entries[0].Location != LocationBody {
			t.Fatalf("body field %q: entries = %+v, want one body entry", name, entries)
		}
		// The recorded field name must not carry format or
		// bidi characters into a report.
		if strings.ContainsAny(entries[0].Field, "\u200b\u2066\u00ad") {
			t.Fatalf("field %q leaked format chars: %q", name, entries[0].Field)
		}
	}
	// Query form: '+' decodes to a space in the name.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenant+id=1", 200, ""),
	}))
	if e.Location != LocationQuery {
		t.Fatalf("entry = %+v, want query hit for tenant+id", e)
	}
	// Lookalikes stay ignored.
	for _, name := range []string{"tenant.idx", "tenant id2", "my tenant id", "tenantid2"} {
		if isTenantField(name) {
			t.Fatalf("isTenantField(%q) = true, want false", name)
		}
	}
}

func TestH19IdentityLabelFoldingCannotDodgeVaries(t *testing.T) {
	// Case, fullwidth and format-character spellings of one
	// label are one identity (identities folds label case);
	// splitting them dodges the varies verdict and leaks
	// bidi controls into Identities/DistinctByID.
	e := only(t, Analyze([]models.Exchange{
		ex("Alice", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
		ex("alice\u2066", "GET", "http://lab/api/p?tenant_id=2", 200, ""),
		ex("ａｌｉｃｅ", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
		ex("alice\u00ad", "GET", "http://lab/api/p?tenant_id=1", 200, ""),
	}))
	if e.Verdict != VerdictVaries || e.MaxDistinct != 2 {
		t.Fatalf("entry = %+v, want varies for one folded identity", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("identities = %q, want [alice]", e.Identities)
	}
	if strings.ContainsAny(fmt.Sprintf("%+v", e), "\u2066\u00ad") {
		t.Fatalf("format chars leaked into %+v", e)
	}
}

func TestH19TemplateFormatCharsFoldAndDoNotLeak(t *testing.T) {
	// A zero-width/bidi spelling of a route segment must
	// aggregate with the plain route (else varies splits
	// across templates) and must not print bidi controls.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/pro\u200bjects?tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/projects?tenant_id=2", 200, ""),
		ex("alice", "GET", "http://lab/api/pro\u202ejects?tenant_id=1", 200, ""),
	}))
	if e.Template != "/api/projects" || e.Hits != 3 || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want aggregated /api/projects varies", e)
	}
	if strings.ContainsAny(e.Template+e.Detail(), "\u200b\u202e") {
		t.Fatalf("format chars leaked: %q", e.Template)
	}
}

func TestH19ArrayBracketMatrixAndBOMCarriers(t *testing.T) {
	// Array-valued JSON tenant field: each scalar element
	// is a client-supplied tenant value.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200,
			`{"tenant_id": ["t1", "t2"]}`),
	}))
	if e.Verdict != VerdictVaries || e.Hits != 2 {
		t.Fatalf("entry = %+v, want array values inventoried", e)
	}
	// PHP/Rails bracket query names.
	for _, q := range []string{
		"tenant_id[]=1&tenant_id[]=2",
		"tenant_id[0]=1&tenant_id[1]=2",
		"tenant[tenant_id]=1&tenant[tenant_id]=2",
	} {
		e = only(t, Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/p?"+q, 200, ""),
		}))
		if e.Verdict != VerdictVaries || e.Location != LocationQuery {
			t.Fatalf("query %q: entry = %+v, want query varies", q, e)
		}
	}
	// Matrix parameter on a path segment.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p;tenant_id=1", 200, ""),
		ex("alice", "GET", "http://lab/api/p;tenant_id=2", 200, ""),
	}))
	if e.Template != "/api/p" || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want matrix tenant inventoried", e)
	}
	// BOM-prefixed JSON and form bodies.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, "\ufeff{\"tenant_id\": \"1\"}"),
		ex("alice", "POST", "http://lab/api/p", 200, "\ufefftenant_id=2"),
	}))
	if e.Verdict != VerdictVaries || e.Hits != 2 {
		t.Fatalf("entry = %+v, want BOM bodies inventoried", e)
	}
}

func TestH19NumericValueCanonicalisationExact(t *testing.T) {
	// Decimal spellings of one number are one tenant;
	// distinct high-precision decimals are not merged by
	// float rounding, and a tiny exponent does not
	// underflow into tenant 0.
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id": 1.50}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id": 1.5}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id": 15e-1}`),
	}))
	if e.MaxDistinct != 1 || e.Verdict != VerdictClientSupplied {
		t.Fatalf("entry = %+v, want one numeric tenant", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id": 1}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id": 1.0000000000000001}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id": 0}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id": 1e-999}`),
	}))
	if e.MaxDistinct != 4 {
		t.Fatalf("entry = %+v, want 4 distinct exact numeric tenants", e)
	}
	// Format characters inside a value do not mint a
	// second tenant.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p?tenant_id=t1", 200, ""),
		ex("alice", "GET", "http://lab/api/p?tenant_id=t1%E2%80%8B", 200, ""),
	}))
	if e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want zero-width value folded", e)
	}
}
