package differ

import (
	"strings"
	"testing"
)

// benchTextBody builds a ~500KB non-JSON (HTML/prose) body with
// the rotating shapes the text path masks sprinkled through it:
// timestamps, UUIDs, long hex, a bearer credential and a
// secret-named assignment per block.
func benchTextBody() string {
	block := `<div class="post"><h2>Release notes for the week</h2>` +
		`<p>Published 2026-12-22T10:00:00Z by the platform team. ` +
		`This paragraph is ordinary prose about access control, ` +
		`object ownership checks and why cross-identity replay ` +
		`needs a deterministic oracle before anyone calls it a ` +
		`finding. Trace 550e8400-e29b-41d4-a716-446655440000 ` +
		`checksum 0123456789abcdef0123456789abcdef01234567 ` +
		`Authorization: Bearer abcdef0123456789 ` +
		`csrf_token=tokvalue123456 session=plainvalue ` +
		`and a link https://example.com/items/42?expires=1999999999 ` +
		`plus more ordinary words to fill the page out.</p></div>` + "\n"
	var sb strings.Builder
	for sb.Len() < 500_000 {
		sb.WriteString(block)
	}
	return sb.String()
}

func BenchmarkNormalizeBodyText500K(b *testing.B) {
	body := benchTextBody()
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = NormalizeBody(body)
	}
}

func BenchmarkDiffText500K(b *testing.B) {
	a := benchTextBody()
	other := strings.Replace(a, "Release notes", "Release notez", 1)
	b.SetBytes(int64(len(a)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Diff(a, other)
	}
}
