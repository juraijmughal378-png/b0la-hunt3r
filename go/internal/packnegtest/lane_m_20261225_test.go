package packnegtest

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/evidence"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
)

// Lane M 2026-12-25: negative-test generation that
// would pass on a vulnerable app, and conversion on
// provenance the pack does not contain.

func laneMSkipped(t *testing.T, p evidence.Pack, want string) {
	t.Helper()
	res := Convert([]PackFinding{FromPack(p)})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, want) {
		t.Fatalf("findings=%d skipped=%+v, want one skip containing %q",
			len(res.Findings), res.Skipped, want)
	}
}

func laneMMutate(mut func(*proofcontract.Pack)) evidence.Pack {
	p := confirmedPack()
	p.Contract.Exchanges = append([]proofcontract.Exchange(nil), p.Contract.Exchanges...)
	mut(&p.Contract)
	return p
}

// The reproduction counters alone are not a
// reproduction: no reproduction exchange, no conversion.
func TestLaneMNoReproductionExchangeSkipped(t *testing.T) {
	laneMSkipped(t, laneMMutate(func(c *proofcontract.Pack) {
		c.Exchanges = c.Exchanges[:2]
	}), "no reproduction exchange")
}

// Two accessed (or reproduction) records of one request
// answering differently are ambiguous provenance, not
// one exchange recorded twice.
func TestLaneMDuplicateExchangeStatusAmbiguity(t *testing.T) {
	laneMSkipped(t, laneMMutate(func(c *proofcontract.Pack) {
		dup := c.Exchanges[1]
		dup.Status = 403
		c.Exchanges = append(c.Exchanges, dup)
	}), "multiple different accessed exchanges")
	laneMSkipped(t, laneMMutate(func(c *proofcontract.Pack) {
		dup := c.Exchanges[2]
		dup.Status = 403
		c.Exchanges = append(c.Exchanges, dup)
	}), "multiple different reproduction exchanges")
	// Identical duplicates still convert.
	res := Convert([]PackFinding{FromPack(laneMMutate(func(c *proofcontract.Pack) {
		c.Exchanges = append(c.Exchanges, c.Exchanges[1], c.Exchanges[2])
	}))})
	if len(res.Findings) != 1 {
		t.Fatalf("identical duplicates: findings=%d skipped=%+v", len(res.Findings), res.Skipped)
	}
}

// A baseline on a different host must not lend its
// status to the owner positive control.
func TestLaneMBaselineOtherHostStatusNotBorrowed(t *testing.T) {
	res := Convert([]PackFinding{FromPack(laneMMutate(func(c *proofcontract.Pack) {
		c.Exchanges[0].URL = "https://other.example.com/api/v1/orders/42"
		c.Exchanges[0].Status = 201
	}))})
	if len(res.Findings) != 1 {
		t.Fatalf("findings=%d skipped=%+v", len(res.Findings), res.Skipped)
	}
	if len(res.Findings[0].OwnerStatuses) != 0 {
		t.Fatalf("owner statuses = %v, want none borrowed from another host",
			res.Findings[0].OwnerStatuses)
	}
}

// A disguised shared_baseline rule (zero-width spelling)
// is still a shared downgrade.
func TestLaneMDisguisedSharedBaselineSkipped(t *testing.T) {
	laneMSkipped(t, laneMMutate(func(c *proofcontract.Pack) {
		c.Oracle.Rule = "shared\u200bbaseline"
	}), "shared-downgraded")
	direct := confirmed()
	direct.Rule = "ｓｈａｒｅｄ＿ｂａｓｅｌｉｎｅ"
	res := Convert([]PackFinding{direct})
	if len(res.Findings) != 0 {
		t.Fatalf("fullwidth shared_baseline converted: %+v", res.Findings)
	}
}

// A supplied template must generalise the proven
// request, not replace it with an unrelated endpoint
// whose suite would pass while the hole stays open.
func TestLaneMTemplateMustGeneraliseAccessedPath(t *testing.T) {
	swap := FromPack(confirmedPack())
	swap.URLTemplate = "/api/v1/public/health/{id}"
	swap.ObjectID = "status"
	res := Convert([]PackFinding{swap})
	if len(res.Findings) != 0 || len(res.Skipped) != 1 ||
		!strings.Contains(res.Skipped[0].Reason, "does not generalise") {
		t.Fatalf("template swap: findings=%d skipped=%+v", len(res.Findings), res.Skipped)
	}
	// Wrong object id for the right template shape.
	wrongID := FromPack(confirmedPack())
	wrongID.URLTemplate = "/api/v1/orders/{id}"
	wrongID.ObjectID = "43"
	if res := Convert([]PackFinding{wrongID}); len(res.Findings) != 0 {
		t.Fatalf("wrong object id converted: %+v", res.Findings)
	}
	// The honest generalisation converts.
	good := FromPack(confirmedPack())
	good.URLTemplate = "/api/v1/orders/{id}"
	good.ObjectID = "42"
	if res := Convert([]PackFinding{good}); len(res.Findings) != 1 {
		t.Fatalf("honest template: findings=%d skipped=%+v", len(res.Findings), res.Skipped)
	}
}
