package pathnorm

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

var knownShapes = map[string]bool{
	ShapeDoubleSlash: true, ShapeDotSegment: true,
	ShapeDotDotSegment: true, ShapeEncodedSlash: true,
	ShapeEncodedBackslash: true, ShapeRawBackslash: true,
	ShapeEncodedDot: true, ShapeDoubleEncoded: true,
	ShapeMatrixParam: true, ShapeTrailingSlash: true,
	ShapeCaseVariant:       true,
	ShapeEncodedUnreserved: true, ShapeControlChar: true,
	ShapeLookalikeChar: true, ShapeEncodedDelimiter: true,
}

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "GET", "https://api.example.test//admin", 200,
		"alice", "GET", "https://api.example.test/admin", 403)
	f.Add("alice", "GET", "https://api.example.test/api/../admin", 200,
		"bob", "GET", "https://api.example.test/admin/", 200)
	f.Add("alice", "GET", "https://api.example.test/Admin", 200,
		"alice", "GET", "https://api.example.test/admin", 403)
	f.Add("alice", "GET", "https://api.example.test/admin%252fusers", 404,
		"alice", "POST", "https://api.example.test/admin;jsessionid=x", 200)
	f.Fuzz(func(t *testing.T,
		id1, method1, url1 string, status1 int,
		id2, method2, url2 string, status2 int) {
		if status1 < 100 || status1 > 599 || status2 < 100 || status2 > 599 {
			return
		}
		entries := Analyze([]models.Exchange{
			{IdentityLabel: id1, Method: method1, URL: url1, Status: status1},
			{IdentityLabel: id2, Method: method2, URL: url2, Status: status2},
		})
		for _, e := range entries {
			// The template is a canonical, folded path:
			// never a raw recorded URL, and free of the
			// spellings canonicalisation removes.
			// (A bare relative path like /Admin is its own
			// canonical template; a full URL never is.)
			if (strings.Contains(url1, "://") && e.Template == url1) ||
				(strings.Contains(url2, "://") && e.Template == url2) {
				t.Fatalf("template echoed raw URL: %q", e.Template)
			}
			if !strings.HasPrefix(e.Template, "/") ||
				strings.Contains(e.Template, "//") ||
				strings.Contains(e.Template, `\`) ||
				strings.Contains(e.Template, ";") {
				t.Fatalf("template not canonical: %q", e.Template)
			}
			if len(e.Shapes) == 0 || !slices.IsSorted(e.Shapes) {
				t.Fatalf("shapes empty or unsorted: %v", e.Shapes)
			}
			for _, shape := range e.Shapes {
				if !knownShapes[shape] {
					t.Fatalf("unknown shape %q", shape)
				}
			}
			if e.Hits <= 0 || e.VariantHits < e.Hits || e.CanonicalRefused < 0 {
				t.Fatalf("counts wrong: %+v", e)
			}
			switch e.Verdict {
			case VerdictVariantServedCanonicalRefused:
				if !e.Loud || e.CanonicalRefused == 0 {
					t.Fatalf("canonical-refused entry not loud/evidence-free: %+v", e)
				}
			case VerdictVariantServed:
				if e.Loud != anyLoud(e.Shapes) {
					t.Fatalf("loud disagrees with shapes: %+v", e)
				}
			case VerdictVariantRefused:
				if e.Loud {
					t.Fatalf("refused entry loud: %+v", e)
				}
			default:
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			if e.Detail() == "" {
				t.Fatalf("empty detail: %+v", e)
			}
		}
		// Loud entries sort before quiet ones.
		for i := 1; i < len(entries); i++ {
			if entries[i].Loud && !entries[i-1].Loud {
				t.Fatalf("loud entry after quiet: %+v", entries)
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	spellings := []string{
		"https://api.example.test/admin",
		"https://api.example.test//admin",
		"https://api.example.test/api/../admin",
		"https://api.example.test/admin/",
		"https://api.example.test/Admin",
		"https://api.example.test/users/%d",
		"https://api.example.test//users/%d",
		"https://api.example.test/admin;jsessionid=x",
	}
	for i := 0; i < 1000; i++ {
		url := spellings[i%len(spellings)]
		if strings.Contains(url, "%d") {
			url = fmt.Sprintf(url, i)
		}
		status := 200
		if i%7 == 0 {
			status = 403
		}
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: fmt.Sprintf("user%d", i%5),
			Method:        "GET", URL: url, Status: status,
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
