package differ

import (
	"strings"
	"testing"
)

func varianceSamples() []string {
	return []string{
		`{"id":7,"owner":"alice","email":"alice@example.com","balance":100,"ts":"2026-12-26T10:00:00Z","request_id":"r-1","ads":["a1"]}`,
		`{"id":7,"owner":"alice","email":"alice@example.com","balance":100,"ts":"2026-12-26T10:00:05Z","request_id":"r-2","ads":["a2"]}`,
		`{"id":7,"owner":"alice","email":"alice@example.com","balance":100,"ts":"2026-12-26T10:00:09Z","request_id":"r-3","ads":["a1","a3"]}`,
	}
}

func TestLearnVarianceBasics(t *testing.T) {
	prof, err := LearnVariance(varianceSamples())
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(prof.VolatilePaths, " ")
	for _, want := range []string{"/ts", "/request_id", "/ads[]"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("volatile missing %s: %v", want, prof.VolatilePaths)
		}
	}
	if !strings.Contains(prof.Notice, "oracle decides") {
		t.Fatalf("notice = %q", prof.Notice)
	}
	// Noise-only difference is equivalent.
	eq, diffs, err := prof.Equivalent(varianceSamples()[0],
		`{"id":7,"owner":"alice","email":"alice@example.com","balance":100,"ts":"2026-12-26T11:00:00Z","request_id":"r-9","ads":["a9"]}`)
	if err != nil || !eq || len(diffs) != 0 {
		t.Fatalf("noise pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}
	// Private difference is not.
	eq, diffs, err = prof.Equivalent(varianceSamples()[0],
		`{"id":7,"owner":"bob","email":"bob@example.com","balance":999,"ts":"2026-12-26T10:00:00Z","request_id":"r-1","ads":["a1"]}`)
	if err != nil || eq || len(diffs) == 0 {
		t.Fatalf("private pair eq=%v diffs=%v err=%v", eq, diffs, err)
	}
}

func TestLearnVarianceRefusesPrivateVolatile(t *testing.T) {
	// Even if a private path varies across baselines
	// (poisoned/mixed samples), it is never learned
	// volatile.
	prof, err := LearnVariance([]string{
		`{"owner":"alice","email":"alice@example.com","note":"b0la-canary-0123456789abcdef0123456789abcdef","ts":1}`,
		`{"owner":"bob","email":"bob@example.com","note":"b0la-canary-fedcba9876543210fedcba9876543210","ts":2}`,
		`{"owner":"carol","email":"carol@example.com","note":"plain","ts":3}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range prof.VolatilePaths {
		if p == "/owner" || p == "/email" || p == "/note" {
			t.Fatalf("private path learned volatile: %v", prof.VolatilePaths)
		}
	}
	if len(prof.RefusedPaths) != 3 {
		t.Fatalf("refused = %v", prof.RefusedPaths)
	}
	eq, _, err := prof.Equivalent(
		`{"owner":"alice","email":"alice@example.com","note":"x","ts":1}`,
		`{"owner":"bob","email":"alice@example.com","note":"x","ts":2}`)
	if err != nil || eq {
		t.Fatalf("owner swap equivalent eq=%v err=%v", eq, err)
	}
}

func TestLearnVarianceBounds(t *testing.T) {
	if _, err := LearnVariance([]string{`{}`, `{}`}); err == nil {
		t.Fatal("2 samples accepted")
	}
	if _, err := LearnVariance([]string{`{}`, `{}`, `not json`}); err == nil {
		t.Fatal("invalid sample accepted")
	}
	prof, err := LearnVariance([]string{`{"a":1}`, `{"a":1}`, `{"a":1}`})
	if err != nil {
		t.Fatal(err)
	}
	if len(prof.VolatilePaths) != 0 || prof.StablePaths != 1 {
		t.Fatalf("stable profile = %+v", prof)
	}
	// New field appearing is a real difference.
	eq, diffs, _ := prof.Equivalent(`{"a":1}`, `{"a":1,"b":2}`)
	if eq || len(diffs) != 1 {
		t.Fatalf("added field eq=%v diffs=%v", eq, diffs)
	}
}
