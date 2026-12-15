package signals

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening suite for the Collect roll-up: ordering must
// be deterministic and loud-first, empty input must stay
// empty, duplicating the same recording must not make
// the signal count explode, and every loud signal must
// carry a real remediation. Fixtures are minimal and
// synthetic (lab hosts only); assertions are on
// invariants, not exact counts, because one exchange set
// feeds every module and side-effect signals are normal.

// hardeningFixture mixes several loud shapes (privileged
// route served, debug endpoint served, sensitive file
// served, error detail leaked) with quiet ones (a field
// visible to one identity and not the other).
func hardeningFixture() []models.Exchange {
	return []models.Exchange{
		ex("alice", "GET", "http://lab/api/admin/users", 200, `[]`),
		ex("alice", "GET", "http://lab/actuator/env", 200, `{"activeProfiles":[]}`),
		ex("alice", "GET", "http://lab/.env", 200, "APP_ENV=lab"),
		ex("alice", "GET", "http://lab/api/documents/9", 500,
			`{"error":"Traceback (most recent call last): File \"app.py\", line 9"}`),
		ex("alice", "GET", "http://lab/api/profile", 200, `{"id":1,"email":"a@x"}`),
		ex("bob", "GET", "http://lab/api/profile", 200, `{"id":2}`),
	}
}

func hardeningLoudQuiet(t *testing.T, found []Signal) (loud, quiet int) {
	t.Helper()
	for _, s := range found {
		if s.Loud {
			loud++
		} else {
			quiet++
		}
	}
	return loud, quiet
}

// TestHardeningCollectDeterministicAcrossRuns: the same
// recording rolled up many times must produce byte-for-
// byte the same slice every time — map iteration inside
// any module must not leak into the output order.
func TestHardeningCollectDeterministicAcrossRuns(t *testing.T) {
	exchanges := hardeningFixture()
	first := Collect(exchanges, nil)
	if len(first) == 0 {
		t.Fatal("fixture produced no signals; determinism would be vacuous")
	}
	for run := 0; run < 25; run++ {
		if got := Collect(exchanges, nil); !reflect.DeepEqual(first, got) {
			t.Fatalf("run %d differs:\nfirst=%+v\ngot  =%+v", run, first, got)
		}
	}
}

// TestHardeningCollectDeterministicUnderInputReversal:
// Collect documents a total order (loud, then module,
// then subject, then verdict), so reversing the recording
// must not change the roll-up. A failure here means two
// signals tie on every sort key but differ elsewhere
// (e.g. Detail), leaving their relative order to chance.
func TestHardeningCollectDeterministicUnderInputReversal(t *testing.T) {
	exchanges := hardeningFixture()
	reversed := make([]models.Exchange, len(exchanges))
	for i, e := range exchanges {
		reversed[len(exchanges)-1-i] = e
	}
	forward := Collect(exchanges, nil)
	backward := Collect(reversed, nil)
	if !reflect.DeepEqual(forward, backward) {
		t.Fatalf("input order changed the roll-up:\nforward =%+v\nbackward=%+v", forward, backward)
	}
}

// TestHardeningCollectLoudFirstOrdering: every loud
// signal precedes every quiet one, and within each band
// the documented (module, subject, verdict) order holds.
func TestHardeningCollectLoudFirstOrdering(t *testing.T) {
	found := Collect(hardeningFixture(), nil)
	loud, quiet := hardeningLoudQuiet(t, found)
	if loud == 0 || quiet == 0 {
		t.Fatalf("fixture must mix loud and quiet, got %d loud / %d quiet: %+v",
			loud, quiet, found)
	}
	seenQuiet := false
	for _, s := range found {
		if !s.Loud {
			seenQuiet = true
		}
		if s.Loud && seenQuiet {
			t.Fatalf("loud signal after quiet one: %+v", found)
		}
	}
	ordered := sort.SliceIsSorted(found, func(i, j int) bool {
		a, b := found[i], found[j]
		if a.Loud != b.Loud {
			return a.Loud
		}
		if a.Module != b.Module {
			return a.Module < b.Module
		}
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		return a.Verdict < b.Verdict
	})
	if !ordered {
		t.Fatalf("signals not in documented order: %+v", found)
	}
}

// TestHardeningCollectEmptyInput: nil, empty and
// spec-only inputs roll up to an empty (non-nil) list,
// and the summary agrees.
func TestHardeningCollectEmptyInput(t *testing.T) {
	cases := map[string]struct {
		exchanges []models.Exchange
		spec      map[string]any
	}{
		"nil exchanges, nil spec":   {nil, nil},
		"empty exchanges, nil spec": {[]models.Exchange{}, nil},
		"nil exchanges, empty spec": {nil, map[string]any{}},
		"empty exchanges and spec":  {[]models.Exchange{}, map[string]any{}},
	}
	for name, tc := range cases {
		got := Collect(tc.exchanges, tc.spec)
		if got == nil {
			t.Errorf("%s: Collect returned nil slice", name)
		}
		if len(got) != 0 {
			t.Errorf("%s: Collect = %+v, want empty", name, got)
		}
		if summary := Summary(got); summary != "0 signal(s), 0 loud" {
			t.Errorf("%s: Summary = %q, want %q", name, summary, "0 signal(s), 0 loud")
		}
	}
	// A single zero-value exchange must not panic the
	// roll-up, whatever verdicts it happens to draw.
	_ = Collect([]models.Exchange{{}}, nil)
}

// TestHardeningCollectDuplicatesDoNotExplode: replaying
// the same recording many times over must not multiply
// the signal count — modules aggregate by template, so
// the count should plateau. A quadratic (per-pair)
// blow-up would grow ~100x between 5 and 50 copies; the
// bound below allows only a small constant of extra
// repetition-shaped verdicts (repeated-use, rate-limit
// style) on top of the 5-copy count.
func TestHardeningCollectDuplicatesDoNotExplode(t *testing.T) {
	base := hardeningFixture()
	repeat := func(copies int) []models.Exchange {
		out := make([]models.Exchange, 0, copies*len(base))
		for i := 0; i < copies; i++ {
			out = append(out, base...)
		}
		return out
	}

	one := Collect(repeat(1), nil)
	five := Collect(repeat(5), nil)
	fifty := Collect(repeat(50), nil)
	t.Logf("signals: 1 copy=%d, 5 copies=%d, 50 copies=%d",
		len(one), len(five), len(fifty))

	if len(one) == 0 {
		t.Fatal("fixture produced no signals; growth check would be vacuous")
	}
	if len(fifty) > len(five)+20 {
		t.Fatalf("duplicates exploded the count: 5 copies=%d signals, 50 copies=%d",
			len(five), len(fifty))
	}
	// Even against the single-copy baseline, 50 copies of
	// the same recording must stay in the same ballpark —
	// nowhere near 50x, let alone 50^2.
	if len(fifty) > 3*len(one)+20 {
		t.Fatalf("50 copies gave %d signals vs %d for one copy", len(fifty), len(one))
	}
}

// TestHardeningLoudSignalsCarryRemediation: every loud
// signal in the roll-up has a module-specific fix —
// non-empty, not the generic fallback, no placeholder
// text — and the text is stable across calls.
func TestHardeningLoudSignalsCarryRemediation(t *testing.T) {
	found := Collect(hardeningFixture(), nil)
	generic := Remediation("no-such-module", "no-such-verdict")
	loud := 0
	for _, s := range found {
		if !s.Loud {
			continue
		}
		loud++
		fix := Remediation(s.Module, s.Verdict)
		if strings.TrimSpace(fix) == "" {
			t.Errorf("loud %s/%s has empty remediation", s.Module, s.Verdict)
		}
		if fix == generic {
			t.Errorf("loud %s/%s fell back to the generic remediation", s.Module, s.Verdict)
		}
		if len(fix) < 20 {
			t.Errorf("loud %s/%s remediation suspiciously short: %q", s.Module, s.Verdict, fix)
		}
		if strings.Contains(strings.ToLower(fix), "todo") {
			t.Errorf("loud %s/%s remediation is a placeholder: %q", s.Module, s.Verdict, fix)
		}
		if again := Remediation(s.Module, s.Verdict); again != fix {
			t.Errorf("remediation for %s/%s not deterministic: %q vs %q",
				s.Module, s.Verdict, fix, again)
		}
	}
	if loud == 0 {
		t.Fatalf("fixture produced no loud signals: %+v", found)
	}
	t.Logf("checked remediation for %d loud signal(s) of %d", loud, len(found))
}
