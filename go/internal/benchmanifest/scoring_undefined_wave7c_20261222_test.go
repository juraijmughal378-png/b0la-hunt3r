package benchmanifest

// Undefined-metric hardening (2026-12-22, wave7C):
// Score must serialise like autorizeimport's metrics
// — snake_case keys, undefined ratios present as
// JSON null, defined-but-zero ratios as numeric 0 —
// so a downstream reader cannot mistake an absent or
// capitalised key for a real value, and the three
// ways flags-per-TP can be undefined (flags with no
// TP, and no flags at all) stay null rather than 0.

import (
	"encoding/json"
	"testing"
)

func wave7CScoreJSON(t *testing.T, sc Score) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(sc)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded
}

func wave7CWantNull(t *testing.T, decoded map[string]json.RawMessage, keys ...string) {
	t.Helper()
	for _, key := range keys {
		v, ok := decoded[key]
		if !ok {
			t.Errorf("key %q absent from Score JSON: %v", key, decoded)
		} else if string(v) != "null" {
			t.Errorf("key %q = %s, want null", key, v)
		}
	}
}

// All-uncertain arm: precision/F1/flags-per-TP are
// undefined and must appear as snake_case nulls;
// recall is a defined numeric 0. No capitalised
// Go-field keys may leak into the JSON.
func TestScoreExternalWave7CUndefinedMetricsJSONNull(t *testing.T) {
	m := sample() // c1 vuln, c2 safe, c3 vuln
	sc, err := m.ScoreExternal(map[string]string{
		"c1": "Is enforced??", "c2": "Is enforced??", "c3": "inconclusive",
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded := wave7CScoreJSON(t, sc)
	wave7CWantNull(t, decoded, "precision", "f1", "flags_per_tp")
	if string(decoded["recall"]) != "0" {
		t.Errorf("recall = %s, want numeric 0", decoded["recall"])
	}
	for _, key := range []string{"tp", "fp", "fn", "tn", "indeterminate", "missing", "flags"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("count key %q absent from Score JSON: %v", key, decoded)
		}
	}
	for _, key := range []string{"TP", "FP", "FN", "TN", "Precision", "Recall", "F1", "Flags", "FlagsPerTP"} {
		if _, ok := decoded[key]; ok {
			t.Errorf("capitalised key %q leaked into Score JSON: %v", key, decoded)
		}
	}
}

// All positive claims wrong: precision/recall/F1 are
// defined numeric 0 (the worst score must not hide
// behind n/a), while flags-per-TP stays null —
// flags were spent with no TP to divide by, which is
// undefined, not 0 and not a JSON-breaking infinity.
func TestScoreExternalWave7CAllWrongF1ZeroFlagsPerTPNull(t *testing.T) {
	m := sample()
	sc, err := m.ScoreExternal(map[string]string{
		"c1": "Is enforced!", "c2": "Bypassed!", "c3": "Is enforced!",
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Flags != 1 || sc.TP != 0 {
		t.Fatalf("score = %+v, want 1 flag and no TP", sc)
	}
	decoded := wave7CScoreJSON(t, sc)
	for _, key := range []string{"precision", "recall", "f1"} {
		if string(decoded[key]) != "0" {
			t.Errorf("%s = %s, want numeric 0", key, decoded[key])
		}
	}
	wave7CWantNull(t, decoded, "flags_per_tp")
}

// No flags and no TP (everything enforced or
// missing): flags-per-TP is 0/0 and precision/F1 have
// no positive claims — all three stay null, recall
// stays a real 0.
func TestScoreExternalWave7CNoFlagsUndefinedStaysNull(t *testing.T) {
	m := sample()
	sc, err := m.ScoreExternal(map[string]string{
		"c1": "Is enforced!", "c2": "Is enforced!",
		// c3 missing: vulnerable, counts FN.
	})
	if err != nil {
		t.Fatal(err)
	}
	if sc.Flags != 0 || sc.TP != 0 || sc.Missing != 1 || sc.FN != 2 {
		t.Fatalf("score = %+v", sc)
	}
	if sc.Precision != nil || sc.F1 != nil || sc.FlagsPerTP != nil {
		t.Errorf("precision/F1/flags-per-TP must be undefined: %+v", sc)
	}
	decoded := wave7CScoreJSON(t, sc)
	wave7CWantNull(t, decoded, "precision", "f1", "flags_per_tp")
	if string(decoded["recall"]) != "0" || string(decoded["flags"]) != "0" {
		t.Errorf("recall/flags = %s/%s, want numeric 0",
			decoded["recall"], decoded["flags"])
	}
}
