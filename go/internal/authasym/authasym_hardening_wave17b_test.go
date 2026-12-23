package authasym

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave17B hardening: a two-parameter segment spelled
// :id-:slug / [id]-[slug] / <id>-<slug> is the same
// resource as {id}-{slug} mid-path (wave 5C grouped the
// trailing spelling, but normalisation left the second
// parameter's name in the grouping key), the read
// baseline tie between public and optional must not
// depend on inventory order, and percent-encoded literal
// punctuation (a%26b, a%20b) or a double-encoded
// parameter (%257Bid%257D) is the same route as its
// literal spelling.
func TestWave17BTwoParamSegmentSpellingsGroup(t *testing.T) {
	for _, write := range []string{
		"/files/:id-:slug/meta",
		"/files/[id]-[slug]/meta",
		"/files/<id>-<slug>/meta",
		"/files/{id}-{slug}/meta",
		"/files/:id.:slug/meta",
	} {
		got := FindAsymmetries([]models.OperationSecurity{
			op("GET", "/files/{id}-{slug}/meta", "secured"),
			op("PUT", write, "public"),
		})
		if write == "/files/:id.:slug/meta" {
			// Dot-glued compares against the dot spelling.
			got = FindAsymmetries([]models.OperationSecurity{
				op("GET", "/files/{id}.{slug}/meta", "secured"),
				op("PUT", write, "public"),
			})
		}
		if len(got) != 1 {
			t.Errorf("write %q: n=%d, want 1 (%+v)", write, len(got), got)
		}
	}
	// The same two-parameter write in two spellings is
	// one asymmetry, not two.
	got := FindAsymmetries([]models.OperationSecurity{
		op("GET", "/files/{id}-{slug}/meta", "secured"),
		op("PUT", "/files/:id-:slug/meta", "public"),
		op("PUT", "/files/{name}-{other}/meta", "public"),
	})
	if len(got) != 1 {
		t.Fatalf("two-param dedup: n=%d, want 1 (%+v)", len(got), got)
	}
	// A literal hyphenated segment stays literal: it is
	// not the parameterised resource.
	if got := FindAsymmetries([]models.OperationSecurity{
		op("GET", "/files/{id}-{slug}/meta", "secured"),
		op("PUT", "/files/read-me/meta", "public"),
	}); len(got) != 0 {
		t.Fatalf("literal segment grouped as parameters: %+v", got)
	}
}

func TestWave17BReadTieOrderIndependent(t *testing.T) {
	a := FindAsymmetries([]models.OperationSecurity{
		op("GET", "/users", "public"),
		op("GET", "/users", "optional"),
		op("PUT", "/users/{id}", "weirdstate"),
	})
	b := FindAsymmetries([]models.OperationSecurity{
		op("GET", "/users", "optional"),
		op("GET", "/users", "public"),
		op("PUT", "/users/{id}", "weirdstate"),
	})
	if !reflect.DeepEqual(a, b) || len(a) != 1 {
		t.Fatalf("read tie depends on order:\n%+v\n%+v", a, b)
	}
	// Unknown-state ties are deterministic too.
	c := FindAsymmetries([]models.OperationSecurity{
		op("GET", "/users", "zeta"),
		op("GET", "/users", "alpha"),
		op("PUT", "/users/{id}", "public"),
	})
	d := FindAsymmetries([]models.OperationSecurity{
		op("GET", "/users", "alpha"),
		op("GET", "/users", "zeta"),
		op("PUT", "/users/{id}", "public"),
	})
	if !reflect.DeepEqual(c, d) {
		t.Fatalf("unknown read tie depends on order:\n%+v\n%+v", c, d)
	}
}

func TestWave17BEncodedLiteralGrouping(t *testing.T) {
	for _, tc := range [][2]string{
		{"/files/a&b", "/files/a%26b"},
		{"/files/a b", "/files/a%20b"},
		{"/files/a,b", "/files/a%2Cb"},
		{"/users/{id}", "/users/%257Bid%257D"},
	} {
		got := FindAsymmetries([]models.OperationSecurity{
			op("GET", tc[0], "secured"),
			op("PUT", tc[1], "public"),
		})
		if len(got) != 1 {
			t.Errorf("%q vs %q: n=%d, want 1 (%+v)", tc[0], tc[1], len(got), got)
		}
	}
	// A double-encoded slash stays inside its segment:
	// decoding %25 must not manufacture a separator.
	if got := FindAsymmetries([]models.OperationSecurity{
		op("GET", "/api/users", "secured"),
		op("PUT", "/api%252Fusers", "public"),
	}); len(got) != 0 {
		t.Errorf("double-encoded slash manufactured a route: %+v", got)
	}
	// Encoded query/fragment/semicolon tails are still
	// stripped, never decoded into the route, and a
	// double-encoded tail cannot smuggle a secret in.
	token := strings.Repeat("aB3", 12)
	for _, write := range []string{
		"/users/{id}%3Fnext=" + token,
		"/users/{id}%253Fnext=" + token,
		"/users/a%3D" + token,
	} {
		got := FindAsymmetries([]models.OperationSecurity{
			op("GET", "/users", "secured"),
			op("PUT", write, "public"),
		})
		for _, g := range got {
			if strings.Contains(g.Path, token) || strings.Contains(g.Detail(), token) {
				t.Errorf("write %q leaked token: %+v", write, g)
			}
		}
	}
}
