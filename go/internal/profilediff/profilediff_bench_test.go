package profilediff

import (
	"fmt"
	"strings"
	"testing"
)

// Benchmarks (2026-12-22): profile-selected comparison of
// realistic response bodies — the per-replay triage cost
// when owner/attacker bodies are diffed under the profile
// their Content-Type selects.

var benchSinkResult Result

func benchJSONBody(note string) string {
	var sb strings.Builder
	sb.WriteString(`{"id":42,"note":"` + note + `","items":[`)
	for i := 0; i < 200; i++ {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"sku":"item-%d","qty":%d,"price":%d.99,"request_id":"r%d"}`,
			i, i%7+1, i%50+1, i)
	}
	sb.WriteString(`],"request_id":"r-final","ad":{"creative":"Shoes"}}`)
	return sb.String()
}

func benchHTMLBody(ad string) string {
	var sb strings.Builder
	sb.WriteString("<body><h1>Alice private page</h1>")
	for i := 0; i < 200; i++ {
		fmt.Fprintf(&sb, `<div class="row"><span>order %d</span><span>total %d.99</span></div>`, i, i%50+1)
	}
	sb.WriteString(`<div class="ad-slot">` + ad + `</div></body>`)
	return sb.String()
}

func BenchmarkCompareJSON(b *testing.B) {
	headers := map[string]string{"Content-Type": "application/json; charset=utf-8"}
	a := benchJSONBody("alice diary")
	other := benchJSONBody("bob diary")
	b.SetBytes(int64(len(a)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkResult = Compare(headers, a, other)
	}
	if benchSinkResult.Verdict != VerdictDifferent {
		b.Fatalf("verdict = %q, want different", benchSinkResult.Verdict)
	}
}

func BenchmarkCompareHTML(b *testing.B) {
	headers := map[string]string{"Content-Type": "text/html; charset=utf-8"}
	a := benchHTMLBody("Shoes sale")
	other := benchHTMLBody("Cars sale")
	b.SetBytes(int64(len(a)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSinkResult = Compare(headers, a, other)
	}
	if benchSinkResult.Verdict != VerdictEqual {
		b.Fatalf("verdict = %q, want equal (ad rotation masked)", benchSinkResult.Verdict)
	}
}
