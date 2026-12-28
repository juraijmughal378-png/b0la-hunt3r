package clientreport

// Review 2026-12-28 (wave D): Build checked the
// confirmation bar only on the first copy of a pack.
// A duplicate copy whose manifest labelling disagreed
// (verified vs invalid, or not-supplied vs invalid)
// merged into the kept finding after that check, so
// Build returned the finding in Findings — counted by
// API consumers — with a failed/conflicting manifest,
// the exact state demotionReason says cannot confirm
// anything. Renderers demoted it; Build must too.

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/proofcontract"
	"strings"
	"testing"
)

func TestReview20261228DuplicateManifestDisagreementDemotesInBuild(t *testing.T) {
	cases := map[string][2]PackIntegrity{
		"verified then invalid": {
			{Manifest: ManifestVerified}, {Manifest: ManifestInvalid},
		},
		"invalid arrives second, none first": {
			{}, {Manifest: ManifestInvalid},
		},
		"absent then invalid": {
			{Manifest: ManifestAbsent}, {Manifest: ManifestInvalid},
		},
	}
	for name, integrity := range cases {
		r, err := Build(Input{
			Packs:         []proofcontract.Pack{bolaPack(), bolaPack()},
			PackIntegrity: []PackIntegrity{integrity[0], integrity[1]},
		})
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		if len(r.Findings) != 0 {
			t.Errorf("%s: Findings = %d, want 0 (untrusted manifest cannot confirm)", name, len(r.Findings))
		}
		if len(r.Excluded) != 1 {
			t.Errorf("%s: Excluded = %d, want 1 triage pack", name, len(r.Excluded))
		}
		if r.BySeverity["high"] != 0 || len(r.ByClass) != 0 {
			t.Errorf("%s: aggregates BySeverity=%v ByClass=%v, want empty", name, r.BySeverity, r.ByClass)
		}
		if r.Duplicates != 1 {
			t.Errorf("%s: Duplicates = %d, want 1", name, r.Duplicates)
		}
		md := Markdown(r)
		if !strings.Contains(md, "No confirmed findings") {
			t.Errorf("%s: markdown does not report zero confirmed findings", name)
		}
	}
	// Positive controls: agreeing copies, and a supplied
	// fact filling a not-supplied one, stay findings.
	for name, integrity := range map[string][2]PackIntegrity{
		"verified twice":  {{Manifest: ManifestVerified}, {Manifest: ManifestVerified}},
		"none then valid": {{}, {Manifest: ManifestVerified}},
		"absent twice":    {{Manifest: ManifestAbsent}, {Manifest: ManifestAbsent}},
	} {
		r, err := Build(Input{
			Packs:         []proofcontract.Pack{bolaPack(), bolaPack()},
			PackIntegrity: []PackIntegrity{integrity[0], integrity[1]},
		})
		if err != nil {
			t.Fatalf("%s: Build: %v", name, err)
		}
		if len(r.Findings) != 1 || len(r.Excluded) != 0 {
			t.Errorf("%s: Findings=%d Excluded=%d, want 1/0", name, len(r.Findings), len(r.Excluded))
		}
	}
}
