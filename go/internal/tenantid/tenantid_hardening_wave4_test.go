package tenantid

// Hardening extra wave4: hostile JSON-number exponent DoS,
// nested bracket
// carriers, UUID/ObjectID case equivalence, JSON body cap.

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 1e-100000 used to hang valueString >29s in big.Rat
// denominator factoring; 1e100000 minted a 100k-digit
// distinct-value key. Both must return fast, keeping the
// raw literal so distinct spellings stay distinct, while
// ordinary exponents still canonicalise.
func TestWave4HostileExponentBounded(t *testing.T) {
	start := time.Now()
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1e-100000}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1e100000}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1e999999999}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":0}`),
	}))
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("hostile exponents took %v", elapsed)
	}
	if e.MaxDistinct != 4 || e.Verdict != VerdictVaries {
		t.Fatalf("entry = %+v, want 4 distinct", e)
	}
	e = only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1e3}`),
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":1000}`),
	}))
	if e.MaxDistinct != 1 {
		t.Fatalf("entry = %+v, want 1e3 == 1000", e)
	}
}

// Nested bracket carriers a binder unwraps.
func TestWave4NestedBracketCarriers(t *testing.T) {
	for _, u := range []string{
		"http://lab/api/p?x[tenant_id][]=2",
		"http://lab/api/p?a[b][org_id]=2",
		"http://lab/api/p?tenant_id[0][x]=2",
	} {
		e := only(t, Analyze([]models.Exchange{ex("alice", "GET", u, 200, "")}))
		if e.Location != LocationQuery || e.Hits != 1 {
			t.Fatalf("%s: entry = %+v", u, e)
		}
	}
	for _, u := range []string{
		"http://lab/api/p?x[tenant_id_evil]=2",
		"http://lab/api/p?x[tenant]=2",
		"http://lab/api/p?x[tenant_id=2",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, "")}); len(entries) != 0 {
			t.Fatalf("%s inventoried: %+v", u, entries)
		}
	}
}

// UUID/ObjectID hex case is one tenant; generic values
// remain case-sensitive (existing test).
func TestWave4HexIDCaseEquivalence(t *testing.T) {
	for _, pair := range [][2]string{
		{"AAAAAAAA-1111-2222-3333-444444444444", "aaaaaaaa-1111-2222-3333-444444444444"},
		{"ABCDEF0123456789ABCDEF01", "abcdef0123456789abcdef01"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "http://lab/api/p?tenant_id="+pair[0], 200, ""),
			ex("alice", "GET", "http://lab/api/p?tenant_id="+pair[1], 200, ""),
		})
		if got := only(t, entries); got.MaxDistinct != 1 || got.Verdict != VerdictClientSupplied {
			t.Fatalf("%v: entry = %+v, want one tenant", pair, got)
		}
	}
}

// JSON bodies get the same 1MiB cap as form bodies.
func TestWave4HugeJSONBodyCapped(t *testing.T) {
	big := `{"tenant_id":2,"pad":"` + strings.Repeat("x", 1<<20) + `"}`
	if entries := Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, big),
	}); len(entries) != 0 {
		t.Fatalf("huge JSON body produced %+v", entries)
	}
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/p", 200, `{"tenant_id":2}`),
	}))
	if e.Hits != 1 {
		t.Fatalf("entry = %+v, want normal JSON still inventoried", e)
	}
}
