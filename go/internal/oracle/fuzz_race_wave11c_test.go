package oracle

// Wave 11C (2026-12-22): short race/fuzz pass over the
// proof core. Existing targets fuzzed JudgeWrite,
// JudgeMarkerlessDelete and CanonicalHash; the read
// judge, private-value extraction and the decision
// combiners (ConfirmTwice / ClassifyCache /
// CombineMarkerless) had no fuzz target, and the
// combiners had no concurrent-determinism race check.

import (
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// FuzzJudgeProofPlacement pins the read judge's proof
// discipline under arbitrary status/body noise: a marker
// or private value confirms only when it is in the replay
// body alone — the same proof in the baseline, negative
// control or unauthenticated body downgrades, never
// confirms — and a single Judge is never reportable and
// never echoes the raw proof into its Decision. A
// bodyless status (1xx/204/205/304) with a recorded
// body is INCONCLUSIVE by design, not a confirmation
// (invariant updated lane I 2026-12-31; the 403 seed
// is the positive control that error bodies confirm).
func FuzzJudgeProofPlacement(f *testing.F) {
	f.Add(200, `{"id":"1","body":"own note"}`, 0)
	f.Add(403, `{"error":"denied"}`, 1)
	f.Add(200, `{"data":{"node":null}}`, 2)
	f.Add(500, `internal error`, 1)
	f.Add(0, ``, 1)
	f.Add(200, `{"email":"x"}`, 5)
	f.Add(302, `<html>login</html>`, 6)
	// Bodyless statuses with a recorded body, and the
	// 403-with-marker positive control (lane I
	// 2026-12-31).
	f.Add(130, `{"id":"1"}`, 1)
	f.Add(204, `{"id":"1"}`, 1)
	f.Add(304, `{"id":"1"}`, 5)
	f.Add(403, `{"error":"denied"}`, 1)
	reg := canary.NewRegistry()
	minted, err := reg.MintFor("alice")
	if err != nil {
		f.Fatal(err)
	}
	marker := minted.Marker
	const privateValue = "alice-private-7f3@example.com"
	f.Fuzz(func(t *testing.T, status int, noise string, placement int) {
		if len(noise) > 4096 {
			return
		}
		placement = ((placement % 7) + 7) % 7
		// Separator matters: proof glued to a noise token
		// ("0alice-private-...") is a different token and
		// the judge's boundary rules rightly refuse it
		// (wave11C fuzz corpus c5fb6f50e1787d62).
		body, baseline, negCtrl, unauth := noise, "", "", ""
		switch placement {
		case 1: // marker in replay body only
			body = noise + "\n" + marker
		case 2: // marker also in B baseline: shared
			body, baseline = noise+"\n"+marker, marker
		case 3: // marker also in negative control: reflected
			body, negCtrl = noise+"\n"+marker, marker
		case 4: // marker also unauthenticated: public
			body, unauth = noise+"\n"+marker, marker
		case 5: // private value in replay body only
			body = noise + "\n" + privateValue
		case 6: // private value also in B baseline: shared
			body, baseline = noise+"\n"+privateValue, privateValue
		}
		d := Judge(Input{
			OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay:              result(status, body),
			PrivateValues:       []PrivateValue{{Field: "email", Value: privateValue}},
			BaselineBodies:      []string{baseline},
			NegativeControlBody: negCtrl,
			UnauthenticatedBody: unauth,
		})
		if d.Reportable {
			t.Fatalf("single Judge reportable: %+v", d)
		}
		if strings.Contains(d.Reason, marker) || strings.Contains(d.Reason, privateValue) {
			t.Fatalf("raw proof echoed in decision: %+v", d)
		}
		validStatus := status >= 100 && status <= 599
		// A bodyless status (1xx interim, 204/205, 304)
		// recorded with a body is an inconsistent
		// evidence record: Judge is intentionally
		// INCONCLUSIVE however clean the proof (lane C
		// guard, 2026-12-31). The placement body always
		// carries the proof, so it is never empty here.
		// A 403 error body still leaks and confirms.
		bodyless := status < 200 || status == 204 ||
			status == 205 || status == 304
		switch placement {
		case 1, 5:
			// A parser-ambiguous body (duplicate keys /
			// trailing data after a JSON document, e.g.
			// JSON noise with the proof appended) is
			// not a clean placement: it downgrades
			// (lane V second pass, 2026-12-29).
			if validStatus && bodyless &&
				d.Verdict != Inconclusive {
				t.Fatalf("proof on bodyless status %d judged %s, want INCONCLUSIVE", status, d.Verdict)
			}
			if validStatus && !bodyless && !jsonAmbiguousBody(body) && d.Verdict != Confirmed {
				t.Fatalf("clean proof placement %d status %d not confirmed: %+v", placement, status, d)
			}
			if !validStatus && d.Verdict != Inconclusive {
				t.Fatalf("proof on invalid status %d judged %s", status, d.Verdict)
			}
		default:
			if d.Verdict == Confirmed {
				t.Fatalf("placement %d status %d confirmed without clean proof: %+v", placement, status, d)
			}
		}
		if d.Verdict == Confirmed && d.Class != ClassObjectRead {
			t.Fatalf("read judge confirmed with class %q", d.Class)
		}
	})
}

// FuzzExtractPrivateValuesNeverInvents pins extraction
// bounds under arbitrary bodies: deterministic, capped,
// every value distinctive-length, deduplicated, free of
// canary markers, and never a substring of an exclusion.
func FuzzExtractPrivateValuesNeverInvents(f *testing.F) {
	f.Add(`{"email":"alice-private-7f3@example.com","lat":12.971598,"name":"alice"}`)
	f.Add(`{"a":{"b":[{"password":"hunter2-hunter2"}]}}`)
	f.Add(`not json`)
	f.Add(`{"email":"bob@example.com"} trailing`)
	f.Add(`[[[{"token":"abcdefgh12345678"}]]]`)
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 8192 {
			return
		}
		const exclude = "excluded-secret-value-9z"
		got := ExtractPrivateValues(body, exclude)
		again := ExtractPrivateValues(body, exclude)
		if fmt.Sprint(got) != fmt.Sprint(again) {
			t.Fatalf("non-deterministic extraction for %q", body)
		}
		if len(got) > MaxPrivateValues {
			t.Fatalf("extracted %d values, cap %d", len(got), MaxPrivateValues)
		}
		seen := map[string]bool{}
		for _, pv := range got {
			if len(pv.Value) < MinPrivateValueLen || len(pv.Value) > MaxPrivateValueLen {
				t.Fatalf("value length %d out of bounds: %q", len(pv.Value), pv.Value)
			}
			if seen[pv.Value] {
				t.Fatalf("duplicate extracted value %q", pv.Value)
			}
			seen[pv.Value] = true
			if len(canary.FindMarkers(pv.Value)) > 0 {
				t.Fatalf("canary marker extracted as private value %q", pv.Value)
			}
			if strings.Contains(exclude, strings.ToLower(pv.Value)) {
				t.Fatalf("excluded value extracted: %q", pv.Value)
			}
		}
	})
}

// FuzzCombinersNeverManufactureReportable drives the
// three decision combiners with arbitrary verdict /
// class / rule / identity combinations: reportable may
// only emerge from two matching confirmed runs, never
// from a mismatch, a self-access pair, or one run alone.
func FuzzCombinersNeverManufactureReportable(f *testing.F) {
	f.Add(0, 0, 0, 0, 0, 0)
	f.Add(0, 1, 1, 0, 2, 0)
	f.Add(2, 2, 3, 3, 1, 1)
	verdicts := []Verdict{Confirmed, NotConfirmed, Inconclusive}
	classes := []Class{ClassObjectRead, ClassObjectDelete, ClassObjectWrite, ClassNone}
	rules := []string{RuleCanaryMarker, RulePrivateValue, RuleStateDeleted, RuleStateAltered, RuleRefused, ""}
	labels := [][2]string{{"alice", "bob"}, {"alice", "alice"}, {"alice", "carol"}, {"", "bob"}}
	pick := func(n, m int) int { return ((n % m) + m) % m }
	mk := func(v, c, r, l int) Decision {
		pair := labels[pick(l, len(labels))]
		return Decision{
			Verdict: verdicts[pick(v, len(verdicts))],
			Class:   classes[pick(c, len(classes))],
			Rule:    rules[pick(r, len(rules))],
			// Identical non-empty hash/field/path: binding
			// is satisfied, so only verdict/class/rule/
			// identity mismatches can block reportable.
			MarkerHash: "abc123", Field: "email", FieldPath: "data.body",
			OwnerLabel: pair[0], AccessedAs: pair[1],
			Reason: "wave11c",
		}
	}
	f.Fuzz(func(t *testing.T, v1, c1, r1, v2, c2, l2 int) {
		first := mk(v1, c1, r1, 0)
		second := mk(v2, c2, r1, l2)
		// Vary second rule with first's seed offset so
		// rule mismatch is reachable too.
		second.Rule = rules[pick(r1+v2, len(rules))]

		bothConfirmed := first.Verdict == Confirmed && second.Verdict == Confirmed
		sameFinding := bothConfirmed &&
			first.OwnerLabel == second.OwnerLabel &&
			first.AccessedAs == second.AccessedAs &&
			distinctIdentities(first.OwnerLabel, first.AccessedAs) &&
			first.Class != "" && first.Class == second.Class &&
			first.Rule != "" && first.Rule == second.Rule &&
			validConfirmedRuleClass(first) && validConfirmedRuleClass(second)

		if d := ConfirmTwice(first, second); d.Reportable && !sameFinding {
			t.Fatalf("ConfirmTwice reportable on mismatch: %+v + %+v -> %+v", first, second, d)
		} else if d.Reportable && d.Reproductions != 2 {
			t.Fatalf("ConfirmTwice reportable with %d reproductions", d.Reproductions)
		}
		// ClassifyCache never upgrades: inputs are not
		// reportable, so its output must not be either.
		if d := ClassifyCache(first, second); d.Reportable {
			t.Fatalf("ClassifyCache manufactured reportable: %+v + %+v -> %+v", first, second, d)
		}
		markerlessOK := bothConfirmed &&
			first.Class == ClassObjectDelete && second.Class == ClassObjectDelete &&
			first.Rule == RuleStateDeleted && second.Rule == RuleStateDeleted &&
			first.OwnerLabel == second.OwnerLabel &&
			first.AccessedAs == second.AccessedAs &&
			distinctIdentities(first.OwnerLabel, first.AccessedAs)
		if d := CombineMarkerless(first, second); d.Reportable && !markerlessOK {
			t.Fatalf("CombineMarkerless reportable on mismatch: %+v + %+v -> %+v", first, second, d)
		}
	})
}

// TestWave11COracleCombinersConcurrentDeterministic is
// the race companion: combiners and token/path helpers
// judged concurrently (matrix runner shape) must return
// byte-identical decisions to the sequential baseline.
func TestWave11COracleCombinersConcurrentDeterministic(t *testing.T) {
	confirmed := Decision{
		Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleCanaryMarker,
		MarkerHash: "abc123", FieldPath: "data.node.body",
		OwnerLabel: "alice", AccessedAs: "bob", Reason: "wave11c",
	}
	refused := Decision{
		Verdict: NotConfirmed, Rule: RuleRefused,
		OwnerLabel: "alice", AccessedAs: "bob", Reason: "wave11c",
	}
	del := Decision{
		Verdict: Confirmed, Class: ClassObjectDelete, Rule: RuleStateDeleted,
		OwnerLabel: "alice", AccessedAs: "bob", Reason: "wave11c",
	}
	body := `{"data":{"node":{"body":"B0LA-CANARY-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}`
	marker := "B0LA-CANARY-" + strings.Repeat("A", 32)
	wantTwice := ConfirmTwice(confirmed, confirmed)
	wantCache := ClassifyCache(confirmed, refused)
	wantMarkerless := CombineMarkerless(del, del)
	wantPath := MarkerFieldPath(body, marker)
	if !wantTwice.Reportable || !wantMarkerless.Reportable || wantCache.Reportable {
		t.Fatalf("baseline shapes wrong: %+v / %+v / %+v", wantTwice, wantCache, wantMarkerless)
	}

	const workers, iters = 8, 100
	errs := make(chan error, workers*iters)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if d := ConfirmTwice(confirmed, confirmed); d != wantTwice {
					errs <- fmt.Errorf("ConfirmTwice drift: %+v", d)
				}
				if d := ClassifyCache(confirmed, refused); d != wantCache {
					errs <- fmt.Errorf("ClassifyCache drift: %+v", d)
				}
				if d := CombineMarkerless(del, del); d != wantMarkerless {
					errs <- fmt.Errorf("CombineMarkerless drift: %+v", d)
				}
				if p := MarkerFieldPath(body, marker); p != wantPath {
					errs <- fmt.Errorf("MarkerFieldPath drift: %q", p)
				}
				if !TokenPresent(`{"id":12,"BasketId":14}`, `"id":12`) {
					errs <- fmt.Errorf("TokenPresent false negative")
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}
