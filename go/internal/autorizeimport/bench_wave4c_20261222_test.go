package autorizeimport

import (
	"fmt"
	"strings"
	"testing"
)

// Wave 4C benchmarks for the 2026-12-22 evening dialect /
// ground-truth code, which shipped without any. A real
// Autorize benchmark run hands this a verdict export with
// one row per case; 1000 rows is the benchmanifest scale.

func benchVerdictCSV(n int, delim string) string {
	verdicts := []string{"Bypassed!", "Is enforced!", "Is Enforced???"}
	var sb strings.Builder
	sb.WriteString(strings.Join(
		[]string{"case_id", "method", "url", "verdict"}, delim) + "\n")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, "case-%04d%sGET%shttps://lab.example/api/orders/%d%s%s\n",
			i, delim, delim, i, delim, verdicts[i%len(verdicts)])
	}
	return sb.String()
}

var benchResultSink Result

func BenchmarkParseCSV1000Rows(b *testing.B) {
	raw := benchVerdictCSV(1000, ",")
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := ParseCSV(strings.NewReader(raw))
		if err != nil {
			b.Fatal(err)
		}
		benchResultSink = res
	}
}

func BenchmarkParseCSVSemicolon1000Rows(b *testing.B) {
	raw := benchVerdictCSV(1000, ";")
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := ParseCSV(strings.NewReader(raw))
		if err != nil {
			b.Fatal(err)
		}
		benchResultSink = res
	}
}

func BenchmarkParseJSON1000Rows(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("[")
	for i := 0; i < 1000; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"case_id":"case-%04d","verdict":"Bypassed!"}`, i)
	}
	sb.WriteString("]")
	raw := sb.String()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res, err := ParseJSON(strings.NewReader(raw))
		if err != nil {
			b.Fatal(err)
		}
		benchResultSink = res
	}
}
