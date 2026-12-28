package report

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signals"
)

// Review 2026-12-28: prepare pre-truncates a module name
// to 256 bytes before scrubbing, but unlike every other
// bounded field the cut was silent — a 300-byte module
// rendered as a 256-byte name with no truncation marker,
// and the module cache keyed on the truncated prefix made
// an exact-256-byte module and a longer module sharing
// that prefix indistinguishable.
func TestReviewModuleTruncationStated(t *testing.T) {
	exact := strings.Repeat("g", 256)
	long := strings.Repeat("g", 300)
	mk := func(module string) signals.Signal {
		return signals.Signal{Module: module, Verdict: "privileged_route_open",
			Subject: "GET /admin", Detail: "observed", Loud: true}
	}

	md := Markdown([]signals.Signal{mk(long)}, Meta{ExchangesScanned: 1})
	if strings.Contains(md, long) {
		t.Errorf("long module rendered whole:\n%s", md)
	}
	if !strings.Contains(md, "- Module: `"+exact+" … \\[truncated\\]`") {
		t.Errorf("long module truncation not stated:\n%s", md)
	}
	if htmlOut := HTML([]signals.Signal{mk(long)}, Meta{}); !strings.Contains(htmlOut, exact+" … [truncated]") {
		t.Errorf("HTML long module truncation not stated:\n%s", htmlOut)
	}

	// Positive controls: an exact-256-byte module and an
	// ordinary module render whole, with no marker, even
	// when a longer module sharing the 256-byte prefix is
	// in the same report (either order).
	for _, found := range [][]signals.Signal{
		{mk(exact), mk(long)},
		{mk(long), mk(exact)},
	} {
		out := Markdown(found, Meta{})
		if !strings.Contains(out, "- Module: `"+exact+"`\n") {
			t.Errorf("exact-256 module lost or marked truncated:\n%s", out)
		}
		if !strings.Contains(out, "- Module: `"+exact+" … \\[truncated\\]`") {
			t.Errorf("long module beside exact prefix not marked:\n%s", out)
		}
	}
	good := Markdown([]signals.Signal{mk("adminpath")}, Meta{})
	if !strings.Contains(good, "- Module: `adminpath`") ||
		strings.Contains(good, "[truncated]") {
		t.Errorf("ordinary module changed:\n%s", good)
	}
}
