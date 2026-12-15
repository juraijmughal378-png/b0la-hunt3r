package methodmix

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening tests, 2026-12-15. Several pin suspected bugs
// (cross-host merging, whitespace/empty methods,
// unparseable URLs collapsing to root, dot-segment splits,
// short-ID and matrix-parameter leakage, control-character
// injection, unknown-verdict Detail); the rest pin
// invariants that already hold.

func TestHardeningMethodWhitespaceTrimmed(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex(" get ", "http://lab/api/docs/9", 401),
		ex("\thead", "http://lab/api/docs/9", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("verdict = %s, want %s (methods %+v)", e.Verdict, VerdictAsymmetry, e.Methods)
	}
	for _, m := range e.Methods {
		if m.Method != strings.TrimSpace(m.Method) {
			t.Fatalf("method %q not trimmed", m.Method)
		}
	}
}

func TestHardeningEmptyMethodIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("", "http://lab/api/docs/9", 200),
		ex("GET", "http://lab/api/docs/9", 401),
	})
	if len(entries) != 0 {
		t.Fatalf("empty method produced entry: %+v", entries)
	}
}

func TestHardeningCrossHostNotMerged(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "http://a.example.test/api/docs/9", 401),
		ex("HEAD", "http://b.example.test/api/docs/9", 200),
	})
	for _, e := range entries {
		if e.Verdict == VerdictAsymmetry {
			t.Fatalf("cross-host asymmetry fabricated: %+v", entries)
		}
	}
}

func TestHardeningUnparseableURLNotRoot(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("GET", "://bad url", 401),
		ex("HEAD", "http://lab/", 200),
	})
	for _, e := range entries {
		if e.Verdict == VerdictAsymmetry {
			t.Fatalf("unparseable URL merged into root: %+v", entries)
		}
	}
}

func TestHardeningDotSegmentsNormalised(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/./docs/9", 401),
		ex("HEAD", "http://lab/api/docs/9", 200),
	}))
	if e.Verdict != VerdictAsymmetry || e.Template != "/api/docs/{id}" {
		t.Fatalf("entry = %+v, want asymmetry on /api/docs/{id}", e)
	}
}

func TestHardeningShortIDsNotLeaked(t *testing.T) {
	for _, seg := range []string{"cust_42", "abc123", "42.json"} {
		e := only(t, Analyze([]models.Exchange{
			ex("HEAD", "http://lab/api/docs/"+seg, 200),
		}))
		if strings.Contains(e.Template, seg) {
			t.Errorf("template %q leaks short ID %q", e.Template, seg)
		}
	}
}

func TestHardeningMatrixParamNotLeaked(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("HEAD", "http://lab/api/docs/9;jsessionid=zzz999", 200),
	}))
	if strings.Contains(e.Template, "zzz999") || strings.Contains(e.Template, "jsessionid") {
		t.Fatalf("template %q leaks matrix parameter", e.Template)
	}
}

func TestHardeningControlCharsNotInOutput(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/docs/9", 401),
		ex("HEAD\n# forged", "http://lab/api/docs/9", 200),
	}))
	if strings.Contains(e.Detail(), "\n") {
		t.Errorf("detail contains newline: %q", e.Detail())
	}
	e2 := only(t, Analyze([]models.Exchange{
		ex("HEAD", "http://lab/api/%0a%23forged/docs", 200),
	}))
	if strings.ContainsAny(e2.Template, "\n\r") {
		t.Fatalf("template contains control char: %q", e2.Template)
	}
}

func TestHardeningDetailUnknownVerdict(t *testing.T) {
	e := Entry{Template: "/api/docs/{id}", Verdict: "bogus",
		Methods: []MethodStat{{Method: "HEAD", Successes: 1, Unusual: true}}}
	if strings.Contains(e.Detail(), "none succeeded") {
		t.Fatalf("unknown verdict misreported as refused: %q", e.Detail())
	}
}

func TestHardeningStatusBoundaries(t *testing.T) {
	// 199 and 300 are not successes; 200 and 299 are.
	e := only(t, Analyze([]models.Exchange{
		ex("HEAD", "http://lab/api/docs/9", 199),
		ex("HEAD", "http://lab/api/docs/9", 300),
		ex("OPTIONS", "http://lab/api/docs/9", 299),
	}))
	if e.Verdict != VerdictOpen {
		t.Fatalf("verdict = %s (%+v)", e.Verdict, e.Methods)
	}
	for _, m := range e.Methods {
		if m.Method == "HEAD" && m.Successes != 0 {
			t.Fatalf("HEAD successes = %d, want 0", m.Successes)
		}
	}
	// Only 401/403/404 count as standard refusals.
	for _, status := range []int{400, 405, 500, 302} {
		e := only(t, Analyze([]models.Exchange{
			ex("GET", "http://lab/api/docs/9", status),
			ex("HEAD", "http://lab/api/docs/9", 200),
		}))
		if e.Verdict != VerdictOpen {
			t.Errorf("standard status %d: verdict = %s, want open", status, e.Verdict)
		}
	}
	for _, status := range []int{401, 403, 404} {
		e := only(t, Analyze([]models.Exchange{
			ex("GET", "http://lab/api/docs/9", status),
			ex("HEAD", "http://lab/api/docs/9", 200),
		}))
		if e.Verdict != VerdictAsymmetry {
			t.Errorf("standard status %d: verdict = %s, want asymmetry", status, e.Verdict)
		}
	}
}

func TestHardeningMethodCaseAndIDFolding(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("get", "http://lab/api/docs/550e8400-e29b-41d4-a716-446655440000", 401),
		ex("head", "http://lab/api/docs/550E8400-E29B-41D4-A716-446655440000", 200),
	}))
	if e.Verdict != VerdictAsymmetry || e.Template != "/api/docs/{id}" {
		t.Fatalf("entry = %+v", e)
	}
	for _, seg := range []string{
		"507f1f77bcf86cd799439011", // ObjectId
		"cust-12345678",            // opaque separator ID
		"-12345",                   // negative numeric ID
		"12345",                    // numeric ID
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("HEAD", "http://lab/api/docs/"+seg, 200),
		}))
		if strings.Contains(e.Template, seg) {
			t.Errorf("template %q leaks ID %q", e.Template, seg)
		}
	}
}

func TestHardeningQueryFragmentUserinfoNotLeaked(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("HEAD", "http://user:pass@lab/api/docs/9?token=zzz999#frag", 200),
	}))
	for _, leak := range []string{"zzz999", "pass", "frag", "token"} {
		if strings.Contains(e.Template, leak) {
			t.Fatalf("template %q leaks %q", e.Template, leak)
		}
	}
}

func TestHardeningDeterministicAndInputUnmutated(t *testing.T) {
	in := []models.Exchange{
		ex("TRACE", "http://lab/z/docs", 405),
		ex("HEAD", "http://lab/a/docs", 200),
		ex("GET", "http://lab/a/docs", 401),
		ex("OPTIONS", "http://lab/m/docs", 200),
	}
	orig := append([]models.Exchange(nil), in...)
	first := Analyze(in)
	for i := 0; i < 20; i++ {
		if got := Analyze(in); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(in, orig) {
		t.Fatalf("input mutated: %+v", in)
	}
	// Methods sorted within each entry.
	for _, e := range first {
		for i := 1; i < len(e.Methods); i++ {
			if e.Methods[i-1].Method >= e.Methods[i].Method {
				t.Fatalf("methods unsorted: %+v", e.Methods)
			}
		}
	}
}

func TestHardeningSlashVariantsMerge(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("GET", "http://lab/api/docs/9/", 401),
		ex("HEAD", "http://lab//api//docs//9", 200),
	}))
	if e.Verdict != VerdictAsymmetry {
		t.Fatalf("entry = %+v", e)
	}
}
