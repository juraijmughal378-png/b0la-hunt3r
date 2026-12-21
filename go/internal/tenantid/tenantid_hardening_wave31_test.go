package tenantid

// Hardening extra wave31, reviewer second pass over wave4:
// aggregate exponent CPU amplification inside the wave4
// per-number bound, dotted binding-path carriers, matrix
// '+' literal, form apostrophe, wider format-rune set.

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave4 bounded one hostile exponent, but canonicalising
// 1e-1000 still cost ~2ms of big.Rat denominator
// factoring; ~130k such literals fit the 1MiB body cap
// (minutes of CPU). Canonicalisation is now linear
// string work and must stay fast in aggregate, while
// keeping exact equivalence/distinctness.
func TestWave31ExponentAggregateBounded(t *testing.T) {
	body := `{"tenant_id":[` + strings.Repeat("1e-1000,", 20000) + `1e-1000]}`
	start := time.Now()
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, body),
	}))
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("20001 hostile exponents took %v", elapsed)
	}
	if e.Hits != 20001 || e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want 20001 hits, one tenant", e)
	}
	// Exact equivalence, including exponents wave4 kept raw.
	for _, pair := range [][2]string{
		{"1e100000", "10e99999"},
		{"1.50", "15e-1"},
		{"1000", "1e3"},
		{"0.001", "1e-3"},
		{"-0", "0"},
		{"12300", "123e2"},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":`+pair[0]+`}`),
			ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":`+pair[1]+`}`),
		}))
		if e.MaxDistinct != 1 {
			t.Fatalf("%v: entry = %+v, want one tenant", pair, e)
		}
	}
	// A JSON number merges with its string spelling.
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":42}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":"42"}`),
	}))
	if e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want 42 == \"42\"", e)
	}
	// Distinct values stay distinct, no float merging.
	for _, pair := range [][2]string{
		{"1", "1.0000000000000001"},
		{"0", "1e-999"},
		{"1e100000", "1e100001"},
		{"-1", "1"},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":`+pair[0]+`}`),
			ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":`+pair[1]+`}`),
		}))
		if e.MaxDistinct != 2 || e.Verdict != VerdictVaries {
			t.Fatalf("%v: entry = %+v, want two tenants", pair, e)
		}
	}
}

// Dotted binding paths and a dotted suffix after brackets
// deliver the tenant field like a bare name does.
func TestWave31DottedCarriers(t *testing.T) {
	for _, u := range []string{
		"http://lab/api/p?filter.tenant_id=2",
		"http://lab/api/p?tenant_id.value=2",
		"http://lab/api/p?a.b.org_id=2",
		"http://lab/api/p?tenant_id[0].x=2",
		"http://lab/api/p?x[tenant_id].y=2",
		"http://lab/api/p?filter.tenant_id[0]=2",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", u, 200, "")}))
		if e.Location != LocationQuery || e.Hits != 1 {
			t.Fatalf("%s: entry = %+v", u, e)
		}
	}
	for _, u := range []string{
		"http://lab/api/p?tenant.idx=2",
		"http://lab/api/p?my.tenant_idx=2",
		"http://lab/api/p?x[tenant_id_evil].y=2",
		"http://lab/api/p?tenant_id[]junk=2",
		"http://lab/api/p?tenant_id[0=2",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, "")}); len(entries) != 0 {
			t.Fatalf("%s inventoried: %+v", u, entries)
		}
	}
}

// In a path matrix parameter '+' is a literal plus, not
// a space: a+b and a%20b are two tenant values there,
// while in the query they remain one (existing test).
func TestWave31MatrixPlusLiteral(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/p;tenant_id=a+b", 200, ""),
		ex("alice", "GET", "http://lab/api/p;tenant_id=a%20b", 200, ""),
	}))
	if e.MaxDistinct != 2 || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want matrix plus distinct from space", e)
	}
}

// An apostrophe in an unrelated form value must not drop
// the whole form body; prose/markup still produce none
// (wave49 test).
func TestWave31FormApostrophe(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, "tenant_id=2&name=O'Brien"),
	}))
	if e.Location != LocationBody || e.Hits != 1 {
		t.Fatalf("entry = %+v, want one body hit", e)
	}
}

// Format characters beyond the old enumerated set (tag
// characters, U+0600) must not split a field name.
func TestWave31WiderFormatRunes(t *testing.T) {
	for _, u := range []string{
		"http://lab/api/p?tenant\U000e0068_id=2",
		"http://lab/api/p?tenant\u0600_id=2",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", u, 200, "")}))
		if e.Hits != 1 {
			t.Fatalf("%q: entry = %+v", u, e)
		}
	}
}
