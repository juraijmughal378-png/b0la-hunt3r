package idanalysis

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ownership"
)

// Review 2026-12-26 (wave 5): credential-shaped samples/families
// under prefixed names, literal-# families pooling with their
// prefix, duplicated redacted samples, and ObjectId entropy.

func TestReview20261226SecretSampleAndFamilyVariants(t *testing.T) {
	for _, id := range []string{
		"access_token=huntertwo", "x-api-key=huntertwo",
		"admin:hunter2", "alice@localhost",
	} {
		p := ProfileFamily("api/things/{id}", []string{id})
		if strings.Contains(strings.Join(p.Sample, "|"), "hunter") ||
			strings.Contains(strings.Join(p.Sample, "|"), "localhost") {
			t.Fatalf("sample for %q leaked: %v", id, p.Sample)
		}
	}
	p := ProfileFamily("api/access_token=huntertwo/{id}", []string{"usr_41"})
	if strings.Contains(p.Family, "huntertwo") {
		t.Fatalf("family leaked credential: %q", p.Family)
	}
	// Positive control: ordinary prefixed IDs stay inspectable.
	if len(p.Sample) != 1 || p.Sample[0] != "usr_41" {
		t.Fatalf("ordinary sample = %v", p.Sample)
	}
}

func TestReview20261226HashInPathFamilyNotMerged(t *testing.T) {
	omap := ownership.NewOwnershipMap()
	observe(omap, "alice", "http://lab.example.test/api/a",
		`{"things":[{"id":1},{"id":2},{"id":3}]}`)
	for _, id := range []string{"4", "5", "6"} {
		observe(omap, "alice", "http://lab.example.test/api/a%23b/"+id, "{}")
	}
	profiles := ProfileFamilies(omap)
	total := 0
	for _, p := range profiles {
		total += p.Count
		if p.Count > 3 {
			t.Fatalf("literal-# family pooled with prefix: %+v", profiles)
		}
	}
	if len(profiles) != 2 || total != 6 {
		t.Fatalf("profiles = %+v, want two families of 3", profiles)
	}
	// Positive control: body field-path families still merge
	// into their base family.
	omap = ownership.NewOwnershipMap()
	observe(omap, "alice", "http://lab.example.test/api/things",
		`{"things":[{"id":1},{"id":2},{"id":3}]}`)
	profiles = ProfileFamilies(omap)
	found := false
	for _, p := range profiles {
		if p.Family == "api/things" && p.Kind == "sequential" && p.Count == 3 {
			found = true
		}
	}
	if !found {
		t.Fatalf("field-path merge lost: %+v", profiles)
	}
}

func TestReview20261226RedactedSampleNotDuplicated(t *testing.T) {
	p := ProfileFamily("api/things/{id}", []string{
		"aaa-token=huntertwo", "m123", "zzz-token=huntertwo",
	})
	redacted := 0
	for _, s := range p.Sample {
		if s == "{redacted}" {
			redacted++
		}
		if strings.Contains(s, "huntertwo") {
			t.Fatalf("sample leaked: %v", p.Sample)
		}
	}
	if redacted != 1 {
		t.Fatalf("sample = %v, want one redacted entry", p.Sample)
	}
}

func TestReview20261226ObjectIdEntropyCapped(t *testing.T) {
	ids := []string{}
	for i := 0; i < 40; i++ {
		ids = append(ids, fmt.Sprintf("%024x",
			0x507f1f77bcf86cd7+uint64(i)*0x9e3779b97f4a7c15%0xffffffffff))
	}
	p := ProfileFamily("api/docs/{id}", ids)
	if p.Kind != "hex" {
		t.Fatalf("kind = %q, want hex", p.Kind)
	}
	// A 24-hex ObjectId carries a timestamp prefix; pooled
	// character entropy must not claim ~96 unguessable bits.
	if p.EntropyBits > 64 {
		t.Fatalf("ObjectId entropy = %v, want <= 64", p.EntropyBits)
	}
	if !strings.Contains(strings.ToLower(p.Note), "timestamp") {
		t.Fatalf("ObjectId note = %q, want timestamp warning", p.Note)
	}
	// Positive control: longer hex keeps the plain hex note.
	long := []string{}
	for i := 0; i < 40; i++ {
		long = append(long, fmt.Sprintf("%032x",
			0x507f1f77bcf86cd7+uint64(i)*0x9e3779b97f4a7c15))
	}
	p = ProfileFamily("api/docs/{id}", long)
	if p.Kind != "hex" || strings.Contains(strings.ToLower(p.Note), "timestamp") {
		t.Fatalf("long hex profile = %+v", p)
	}
}
