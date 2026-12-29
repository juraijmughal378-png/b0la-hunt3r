package mlrank

import "testing"

// Lane D 2026-12-29: a constant reference feature put
// every quantile edge on the constant, so current values
// below it landed in the same first bin as the reference
// and DriftPSI read exactly 0 — "no drift" — for a total
// downward shift. Upward shifts were caught; downward
// were invisible.
func TestAdversarial20261229DriftPSIConstantReference(t *testing.T) {
	rows := func(depth float64, n int) []Row {
		out := make([]Row, n)
		for i := range out {
			f := make([]float64, len(FeatureNames))
			f[3] = depth // path_depth
			out[i] = Row{Features: f, Label: LabelDefended, Source: "synthetic"}
		}
		return out
	}
	ref := rows(5, 50)
	if psi := DriftPSI(ref, rows(2, 50)); psi[3] <= 0.25 {
		t.Errorf("constant ref, all current below: PSI=%v, want >0.25 (significant drift)", psi[3])
	}
	if psi := DriftPSI(ref, rows(9, 50)); psi[3] <= 0.25 {
		t.Errorf("constant ref, all current above: PSI=%v, want >0.25", psi[3])
	}
	// Positive control: identical constant reads zero drift.
	if psi := DriftPSI(ref, rows(5, 50)); psi[3] != 0 {
		t.Errorf("identical constant: PSI=%v, want 0", psi[3])
	}
	// Half moved below is still material drift, not zero.
	mixed := append(rows(5, 25), rows(2, 25)...)
	if psi := DriftPSI(ref, mixed); psi[3] <= 0.1 {
		t.Errorf("constant ref, half current below: PSI=%v, want >0.1", psi[3])
	}
}
