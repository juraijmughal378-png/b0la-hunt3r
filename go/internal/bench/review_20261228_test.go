package bench

import "testing"

// Review 2026-12-28: hasHostileChars rejected C0 controls
// and DEL but not the C1 control range U+0080-U+009F.
// U+009B is CSI (a terminal escape introducer) and U+0085
// is NEL (a line break), so a path carrying either could
// still forge/reorder lines when the caller echoes it in
// a read error — the exact harm the check exists to stop.
func TestReview20261228C1ControlPathNamesRejected(t *testing.T) {
	for _, argv := range [][]string{
		{"export\u009b31m.json"},    // CSI
		{"export\u0085forged.json"}, // NEL
		{"export\u0080.json"},       // first C1 control
		{"export\u009f.json"},       // last C1 control
		{"--spec", "spec\u009b.json", "a.json"},
		{"--spec=spec\u0085.json", "a.json"},
	} {
		if _, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) accepted C1 control in path name", argv)
		}
	}
	// Positive controls: ordinary and non-ASCII names just
	// past the C1 range (U+00E9) still parse.
	args, err := ParseArgs([]string{"--spec", "spéc.json", "éxport-ü.json", "plain.json"})
	if err != nil || args.SpecPath != "spéc.json" || len(args.Exports) != 2 {
		t.Errorf("ordinary unicode paths rejected: %+v, %v", args, err)
	}
}
