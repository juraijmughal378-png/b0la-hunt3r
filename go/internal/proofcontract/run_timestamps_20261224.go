package proofcontract

// Per-run reproduction timestamps (2026-12-24, Week 4
// audit section 2 residual: "no per-run timestamps are
// recorded").
//
// reproduction.run_timestamps is an optional schema-v2
// field: one UTC RFC 3339 timestamp per confirmed run,
// in run order. It is an attestation by the generating
// tool (packs are unsigned — see the audit gap 5), but
// it makes the attestation checkable for internal
// consistency: a pack can no longer claim 5 runs while
// timestamping 2, run the second confirmation before
// the first, or timestamp a run after the pack itself
// was generated.
//
// Absence stays valid (older v2 packs, and callers that
// did not record run times, are not retroactively
// invalid); presence must be exact and consistent.
// A v1 pack carrying the field is rejected with the
// other v2 fields, and a pre-2026-12-24 v2 reader
// rejects it as an unknown field — fail-closed both
// ways, never silently ignored.

import "time"

// validateRunTimestamps checks reproduction.run_timestamps
// consistency. Called from Validate.
func validateRunTimestamps(pack Pack, add func(string, ...any)) {
	stamps := pack.Reproduction.RunTimestamps
	if len(stamps) == 0 {
		return
	}
	if pack.SchemaVersion != SchemaVersion {
		// Also covered by the v2-fields check in Validate
		// for the v1 label; kept explicit (and covering
		// any other label) so this validator stands alone.
		add("reproduction.run_timestamps is a schema v%d field; declare schema_version %d",
			SchemaVersion, SchemaVersion)
	}
	if pack.GeneratedAt == "" {
		// Without generated_at the future-run check has
		// no anchor and stamps from any year validate:
		// presence of run_timestamps therefore requires
		// the generation stamp they are checked against
		// (lane E review). Absent stamps keep the older
		// optional-generated_at behaviour.
		add("reproduction.run_timestamps requires generated_at: run times cannot be checked against pack generation without it")
	}
	if len(stamps) != pack.Reproduction.Runs {
		add("reproduction.run_timestamps has %d entries but reproduction.runs is %d; timestamp every confirmed run or none",
			len(stamps), pack.Reproduction.Runs)
	}
	var prev time.Time
	prevIdx := -1
	for i, s := range stamps {
		if !validGeneratedAt(s) {
			add("reproduction.run_timestamps[%d] must be a UTC RFC 3339 timestamp, got %q", i, s)
			continue
		}
		t, _ := time.Parse(time.RFC3339Nano, s)
		// Compare against the last valid stamp, named
		// by its real index: a malformed entry must not
		// reset the order check or misattribute it.
		if prevIdx >= 0 && t.Before(prev) {
			add("reproduction.run_timestamps must be in run order: [%d] %q is before [%d] %q",
				i, s, prevIdx, stamps[prevIdx])
		}
		prev, prevIdx = t, i
	}
	// No run can postdate the pack that records it.
	if pack.GeneratedAt != "" && validGeneratedAt(pack.GeneratedAt) && prevIdx >= 0 {
		generated, _ := time.Parse(time.RFC3339Nano, pack.GeneratedAt)
		if prev.After(generated) {
			add("reproduction.run_timestamps last entry %q is after generated_at %q; a pack cannot record a future run",
				stamps[prevIdx], pack.GeneratedAt)
		}
	}
}
