package evidence

// Evidence builder run-timestamp wiring (2026-12-24).

import (
	"strings"
	"testing"
	"time"
)

func TestBuildRunTimestamps(t *testing.T) {
	in, _ := confirmedInput(t)
	gen := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	in.GeneratedAt = gen
	in.RunTimestamps = []time.Time{
		time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 24, 10, 1, 0, 0, time.UTC),
	}
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	stamps := pack.Contract.Reproduction.RunTimestamps
	if len(stamps) != 2 || stamps[0] != "2026-12-24T10:00:00Z" ||
		stamps[1] != "2026-12-24T10:01:00Z" {
		t.Fatalf("stamps wrong: %v", stamps)
	}
	if !strings.Contains(string(pack.ContractJSON), `"run_timestamps"`) {
		t.Fatal("contract JSON missing run_timestamps")
	}
}

func TestBuildRunTimestampsRefusals(t *testing.T) {
	gen := time.Date(2026, 12, 24, 10, 5, 0, 0, time.UTC)
	t0 := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	cases := map[string][]time.Time{
		"count mismatch": {t0},
		"out of order":   {t0.Add(time.Minute), t0},
		"after generation": {t0,
			gen.Add(time.Minute)},
		"zero": {t0, {}},
	}
	for name, stamps := range cases {
		in, _ := confirmedInput(t)
		in.GeneratedAt = gen
		in.RunTimestamps = stamps
		if _, err := Build(in); err == nil {
			t.Errorf("%s: Build accepted bad run timestamps", name)
		}
	}
	// Absent stays absent (no invented stamps).
	in, _ := confirmedInput(t)
	in.GeneratedAt = gen
	pack, err := Build(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Contract.Reproduction.RunTimestamps) != 0 {
		t.Fatalf("stamps invented: %v", pack.Contract.Reproduction.RunTimestamps)
	}
}
