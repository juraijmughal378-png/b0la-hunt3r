package negtest

import (
	"fmt"
	"testing"
)

// benchFindings builds n realistic confirmed findings across
// methods and resource types, as a large pentest report would
// hand to the regression-suite generator.
func benchFindings(n int) []Finding {
	resources := []string{"orders", "invoices", "documents", "projects", "users", "payments", "tickets", "reports"}
	methods := []string{"GET", "PUT", "PATCH", "DELETE", "POST"}
	out := make([]Finding, n)
	for i := range out {
		method := methods[i%len(methods)]
		f := Finding{
			ID:          fmt.Sprintf("finding-%03d", i),
			Method:      method,
			URLTemplate: fmt.Sprintf("/api/v1/%s/{id}", resources[i%len(resources)]),
			ObjectID:    fmt.Sprintf("%d", 1000+i),
			Owner:       "alice",
			Attacker:    "bob",
		}
		if method == "PUT" || method == "PATCH" || method == "POST" {
			f.RequestBody = fmt.Sprintf(`{"title":"updated-%d","amount":%d}`, i, i*7)
			f.OwnerStatuses = []int{200}
		}
		if method == "DELETE" {
			f.OwnerStatuses = []int{204}
		}
		out[i] = f
	}
	return out
}

var benchSuiteSink Suite

func BenchmarkGenerate1(b *testing.B) {
	findings := benchFindings(1)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		suite, err := Generate(findings, Options{})
		if err != nil {
			b.Fatal(err)
		}
		benchSuiteSink = suite
	}
}

func BenchmarkGenerate10(b *testing.B) {
	findings := benchFindings(10)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		suite, err := Generate(findings, Options{})
		if err != nil {
			b.Fatal(err)
		}
		benchSuiteSink = suite
	}
}

func BenchmarkGenerate100(b *testing.B) {
	findings := benchFindings(100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		suite, err := Generate(findings, Options{})
		if err != nil {
			b.Fatal(err)
		}
		benchSuiteSink = suite
	}
}
