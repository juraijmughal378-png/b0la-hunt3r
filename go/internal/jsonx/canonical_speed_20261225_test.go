package jsonx

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// Speed lane 2026-12-25 benchmarks: differ JSON cost is
// Parse + Canonical render, so measure both together on a
// realistic object body and on a many-key/number body.
func BenchmarkParseCanonical(b *testing.B) {
	body := []byte(`{"id":"42","title":"note","body":"` + strings.Repeat("x", 4096) +
		`","updated_at":"2026-12-15","version":3,"tags":["a","b","c"]}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for i := 0; i < b.N; i++ {
		v, err := Parse(body)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := Canonical(v); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseCanonicalManyKeys(b *testing.B) {
	var sb strings.Builder
	sb.WriteByte('{')
	for i := 0; i < 100; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `"key%03d":%d`, i, i*7)
	}
	sb.WriteByte('}')
	body := []byte(sb.String())
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for i := 0; i < b.N; i++ {
		v, err := Parse(body)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := Canonical(v); err != nil {
			b.Fatal(err)
		}
	}
}

// Canonical of a json.Number must match encoding/json
// Marshal exactly, including which literals are errors
// and the empty-Number "0" quirk.
func TestCanonicalNumberMatchesMarshal20261225(t *testing.T) {
	nums := []string{
		"", "0", "-0", "1", "-1", "123456789012345678901234567890",
		"2.50", "0.1", "-0.5e-10", "1e10", "1E+10", "1e999", "5e-324",
		"01", "+1", ".5", "1.", "1e", "1e+", "-", "NaN", "Inf",
		"0x1", " 1", "1 ", "--1", "1e1.5", "1a", "١٢٣",
	}
	for _, n := range nums {
		want, wantErr := json.Marshal(json.Number(n))
		got, gotErr := Canonical(json.Number(n))
		if (wantErr == nil) != (gotErr == nil) {
			t.Errorf("Number %q: Canonical err=%v, Marshal err=%v", n, gotErr, wantErr)
			continue
		}
		if wantErr == nil && string(got) != string(want) {
			t.Errorf("Number %q: Canonical=%s, Marshal=%s", n, got, want)
		}
	}
}

// Dumps output captured pre-optimisation (speed lane
// 2026-12-25): HTML escapes on, duplicate Keys once,
// empty Number renders 0, invalid Number renders null.
func TestDumpsSpeedCorpusUnchanged(t *testing.T) {
	cases := []struct {
		in   any
		want string
	}{
		{&Object{Keys: []string{"b", "a", "b"}, Values: map[string]any{"a": "<x>&\u2028", "b": json.Number("2.50")}},
			"{\"b\": 2.50, \"a\": \"\\u003cx\\u003e\\u0026\\u2028\"}"},
		{[]any{"é\xff", json.Number(""), json.Number("bad"), nil, true, 1.5},
			"[\"é\\ufffd\", 0, null, null, true, 1.5]"},
		{"plain <>& \"q\"", "\"plain \\u003c\\u003e\\u0026 \\\"q\\\"\""},
		{(*Object)(nil), "null"},
		{[]any(nil), "[]"},
	}
	for i, c := range cases {
		if got := Dumps(c.in); got != c.want {
			t.Errorf("case %d Dumps = %q, want %q", i, got, c.want)
		}
	}
}

// Random number-alphabet strings: Canonical(Number)
// must agree with Marshal on bytes and error presence.
func TestCanonicalNumberRandomVsMarshal20261225(t *testing.T) {
	rng := rand.New(rand.NewSource(20261225))
	alphabet := []byte("0123456789.eE+-a")
	for trial := 0; trial < 4000; trial++ {
		n := make([]byte, rng.Intn(12))
		for i := range n {
			n[i] = alphabet[rng.Intn(len(alphabet))]
		}
		want, wantErr := json.Marshal(json.Number(n))
		got, gotErr := Canonical(json.Number(n))
		if (wantErr == nil) != (gotErr == nil) {
			t.Fatalf("Number %q: Canonical err=%v, Marshal err=%v", n, gotErr, wantErr)
		}
		if wantErr == nil && string(got) != string(want) {
			t.Fatalf("Number %q: Canonical=%s, Marshal=%s", n, got, want)
		}
	}
}
