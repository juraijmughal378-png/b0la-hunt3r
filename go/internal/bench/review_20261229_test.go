package bench

import (
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 (lane F): braille blank and the
// interlinear-annotation / object-replacement characters
// are invisible in an echoed path exactly like the
// zero-width classes already rejected, but ParseArgs
// accepted them in export and spec names.
func TestReview20261229InvisiblePathCharsRejected(t *testing.T) {
	for _, argv := range [][]string{
		{"a\u2800.json"},
		{"a\ufffc.json"},
		{"a\ufff9.json"},
		{"--spec", "s\u2800.json", "a.json"},
		{"--spec=s\ufffc.json", "a.json"},
	} {
		if _, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) accepted an invisible path character", argv)
		}
	}
	// Positive control: ordinary names still parse, and a
	// fake-clock run still aggregates exactly.
	args, err := ParseArgs([]string{"--iterations=3", "a.json", "b.json"})
	if err != nil || args.Iterations != 3 || len(args.Exports) != 2 {
		t.Fatalf("ParseArgs ordinary = %+v, %v", args, err)
	}
	times := []time.Time{time.Unix(100, 0), time.Unix(100, 300_000_000)}
	i := 0
	clock := func() time.Time { v := times[i]; i++; return v }
	res, err := Run([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: `{"id":42}`},
	}, nil, 3, clock)
	if err != nil || res.Total != 300*time.Millisecond || res.Iterations != 3 {
		t.Fatalf("Run fake clock = %+v, %v", res, err)
	}
}
