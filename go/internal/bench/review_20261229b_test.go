package bench

import (
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (lane AA): the same file given as
// both --spec and an export (duplicate field, any cleaned
// spelling) was accepted, so one recording would be
// parsed as the spec and counted as an export.
func TestReview20261229bSpecExportDuplicateRejected(t *testing.T) {
	for _, argv := range [][]string{
		{"--spec", "a.json", "a.json"},
		{"--spec=./a.json", "a.json"},
		{"--spec", "dir/../a.json", "a.json"},
		{"a.json", "--spec=a.json"},
	} {
		if _, err := ParseArgs(argv); err == nil {
			t.Errorf("ParseArgs(%q) accepted spec/export duplicate", argv)
		}
	}
	// Positive control: distinct spec and export parse, and
	// a fake-clock run still aggregates exactly.
	args, err := ParseArgs([]string{"--spec", "spec.json", "--iterations=2", "a.json"})
	if err != nil || args.SpecPath != "spec.json" || len(args.Exports) != 1 {
		t.Fatalf("ParseArgs distinct = %+v, %v", args, err)
	}
	times := []time.Time{time.Unix(200, 0), time.Unix(200, 100_000_000)}
	i := 0
	clock := func() time.Time { v := times[i]; i++; return v }
	res, err := Run([]models.Exchange{
		{IdentityLabel: "alice", Method: "GET",
			URL: "https://lab.test/api/users/42", Status: 200,
			ResponseBody: `{"id":42}`},
	}, nil, 2, clock)
	if err != nil || res.Total != 100*time.Millisecond || res.Iterations != 2 {
		t.Fatalf("Run fake clock = %+v, %v", res, err)
	}
}
