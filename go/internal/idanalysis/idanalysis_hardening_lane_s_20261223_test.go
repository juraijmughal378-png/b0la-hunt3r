package idanalysis

import (
	"strings"
	"testing"
)

// Lane S 2026-12-23 adversarial review: spelling variants
// of one ID (prefixed leading zeros, braced/URN UUIDs)
// must not fabricate density or inflate the count; glued
// credential shapes must not print in Sample; time-ordered
// UUIDs are order-revealing, not "unguessable", and pooled
// entropy never exceeds a UUID's 122 bits.

func TestLaneSPrefixedLeadingZerosAreOneID(t *testing.T) {
	p := ProfileFamily("/docs/{id}",
		[]string{"usr_001", "usr_01", "usr_1"})
	if p.Count != 1 || p.Kind == "sequential" || p.Predictable {
		t.Fatalf("one ID in three spellings = %+v, want count 1, not sequential", p)
	}
	// Two distinct values, one spelled twice, are still
	// only two observations — below the sequential floor.
	p = ProfileFamily("/docs/{id}",
		[]string{"usr_1", "usr_2", "usr_02"})
	if p.Count != 2 || p.Kind == "sequential" || p.Predictable {
		t.Fatalf("two values = %+v, want count 2, not sequential", p)
	}
	// Genuinely dense prefixed IDs still profile sequential.
	p = ProfileFamily("/docs/{id}",
		[]string{"usr_001", "usr_002", "usr_003"})
	if p.Count != 3 || p.Kind != "sequential" || !p.Predictable {
		t.Fatalf("dense prefixed = %+v, want sequential", p)
	}
}

func TestLaneSUUIDSpellingsAreOneID(t *testing.T) {
	p := ProfileFamily("/docs/{id}", []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"{550E8400-E29B-41D4-A716-446655440000}",
		"urn:uuid:550e8400-e29b-41d4-a716-446655440000",
		"URN:UUID:550E8400-E29B-41D4-A716-446655440000",
	})
	if p.Count != 1 || p.Kind != "uuid" {
		t.Fatalf("one UUID in four spellings = %+v, want count 1 uuid", p)
	}
	if len(p.Sample) != 1 ||
		p.Sample[0] != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("sample = %v, want plain spelling", p.Sample)
	}
}

func TestLaneSGluedSecretSampleRedacted(t *testing.T) {
	p := ProfileFamily("/docs/{id}", []string{
		"xsk-live-abcdefgh12345678",
		"xghp_abcdefgh12345678",
		"task-force-123456",
	})
	joined := strings.Join(p.Sample, ",")
	if strings.Contains(joined, "sk-live") ||
		strings.Contains(joined, "ghp_") {
		t.Fatalf("glued secret leaked in sample: %q", joined)
	}
	// An ordinary slug sample stays inspectable.
	if !strings.Contains(joined, "task-force") {
		t.Fatalf("ordinary sample over-redacted: %q", joined)
	}
	// A family segment that is an ordinary word stays.
	p = ProfileFamily("/asia/docs/{id}", []string{"1", "2", "3"})
	if p.Family != "/asia/docs/{id}" {
		t.Fatalf("family = %q, want /asia/docs/{id}", p.Family)
	}
}

func TestLaneSTimeOrderedUUIDHonesty(t *testing.T) {
	v4 := ProfileFamily("/docs/{id}", []string{
		"550e8400-e29b-41d4-a716-446655440000",
		"550e8400-e29b-41d4-a716-446655440001",
		"550e8400-e29b-41d4-a716-446655440002",
		"550e8400-e29b-41d4-a716-446655440003",
	})
	if v4.Kind != "uuid" || v4.EntropyBits > 122 {
		t.Fatalf("v4 = %+v, want uuid with entropy <= 122", v4)
	}
	if strings.Contains(v4.Note, "Time-ordered") {
		t.Fatalf("v4 note = %q, want plain uuid note", v4.Note)
	}
	for name, ids := range map[string][]string{
		"v1": {
			"6ba7b810-9dad-11d1-80b4-00c04fd430c8",
			"6ba7b811-9dad-11d1-80b4-00c04fd430c8",
			"6ba7b812-9dad-11d1-80b4-00c04fd430c8",
		},
		"v7": {
			"01890a5d-ac96-774b-bcce-b302099a8057",
			"01890a5d-ac97-774b-bcce-b302099a8057",
			"01890a5d-ac98-774b-bcce-b302099a8057",
		},
	} {
		p := ProfileFamily("/docs/{id}", ids)
		if p.Kind != "uuid" || p.Predictable {
			t.Fatalf("%s = %+v, want uuid, predictable stays sequential-only", name, p)
		}
		if !strings.Contains(p.Note, "Time-ordered") ||
			strings.Contains(p.Note, "unguessable in practice") {
			t.Fatalf("%s note = %q, want time-ordered honesty", name, p.Note)
		}
		if p.EntropyBits > 74 {
			t.Fatalf("%s entropy = %v, want <= 74", name, p.EntropyBits)
		}
	}
}
