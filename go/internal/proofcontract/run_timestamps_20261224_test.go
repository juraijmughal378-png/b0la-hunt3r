package proofcontract

// Per-run timestamps (2026-12-24).

import (
	"strings"
	"testing"
)

func packWithStamps(stamps []string, runs int) Pack {
	pack := validPack()
	pack.SchemaVersion = SchemaVersion
	pack.GeneratedAt = "2026-12-24T10:05:00Z"
	pack.Reproduction.Runs = runs
	pack.Reproduction.RunTimestamps = stamps
	return pack
}

func TestRunTimestampsValid(t *testing.T) {
	pack := packWithStamps([]string{
		"2026-12-24T10:00:00Z", "2026-12-24T10:01:30Z",
	}, 2)
	if res := Validate(pack); !res.Valid {
		t.Fatalf("valid stamps rejected: %v", res.Problems)
	}
	// Equal timestamps (same-second runs) are in order.
	pack = packWithStamps([]string{
		"2026-12-24T10:00:00Z", "2026-12-24T10:00:00Z",
	}, 2)
	if res := Validate(pack); !res.Valid {
		t.Fatalf("equal stamps rejected: %v", res.Problems)
	}
	// Absence stays valid.
	pack = packWithStamps(nil, 2)
	if res := Validate(pack); !res.Valid {
		t.Fatalf("absent stamps must stay valid: %v", res.Problems)
	}
}

func TestRunTimestampsCountMustEqualRuns(t *testing.T) {
	for _, tc := range []struct {
		stamps []string
		runs   int
	}{
		{[]string{"2026-12-24T10:00:00Z"}, 2},
		{[]string{"2026-12-24T10:00:00Z", "2026-12-24T10:01:00Z",
			"2026-12-24T10:02:00Z"}, 2},
	} {
		res := Validate(packWithStamps(tc.stamps, tc.runs))
		if res.Valid || !strings.Contains(strings.Join(res.Problems, ";"),
			"timestamp every confirmed run or none") {
			t.Fatalf("stamps=%v runs=%d: want count problem, got %v",
				tc.stamps, tc.runs, res.Problems)
		}
	}
}

func TestRunTimestampsOrderAndFuture(t *testing.T) {
	pack := packWithStamps([]string{
		"2026-12-24T10:02:00Z", "2026-12-24T10:01:00Z",
	}, 2)
	if res := Validate(pack); res.Valid ||
		!strings.Contains(strings.Join(res.Problems, ";"), "in run order") {
		t.Fatalf("out-of-order stamps accepted: %v", res.Problems)
	}
	pack = packWithStamps([]string{
		"2026-12-24T10:04:00Z", "2026-12-24T10:06:00Z",
	}, 2)
	if res := Validate(pack); res.Valid ||
		!strings.Contains(strings.Join(res.Problems, ";"), "after generated_at") {
		t.Fatalf("future run accepted: %v", res.Problems)
	}
}

func TestRunTimestampsMalformedAndV1(t *testing.T) {
	for _, bad := range []string{
		"2026-12-24 10:00:00", "2026-12-24T10:00:00+05:00",
		"not-a-time", "",
	} {
		pack := packWithStamps([]string{bad, "2026-12-24T10:01:00Z"}, 2)
		if res := Validate(pack); res.Valid {
			t.Fatalf("malformed stamp %q accepted", bad)
		}
	}
	pack := packWithStamps([]string{
		"2026-12-24T10:00:00Z", "2026-12-24T10:01:00Z",
	}, 2)
	pack.SchemaVersion = LegacySchemaVersion
	pack.GeneratedAt = ""
	if res := Validate(pack); res.Valid ||
		!strings.Contains(strings.Join(res.Problems, ";"), "v2 fields") {
		t.Fatalf("v1 pack with run_timestamps accepted: %v", res.Problems)
	}
}
