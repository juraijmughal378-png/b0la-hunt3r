package searchfilter

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave17B hardening: aggregation must not depend on
// exchange order (the reported sort/deep parameter was
// whichever request arrived first), fullwidth and padded
// query spellings are the same search as their ASCII
// route spelling (wave 5C folded the path only), the
// hyphen/camel parameter spellings are the same schema
// as the underscore ones, grouped regex match-alls and
// SQL %_% bound nothing, a BOM-prefixed JSON filter is
// still a JSON filter, and Detail must not print a
// plain token-shaped parameter name.
func TestWave17BAggregationOrderIndependent(t *testing.T) {
	sortA := Analyze([]models.Exchange{
		ex("alice", "GET", "https://x.test/search?sort_by=x", 200),
		ex("bob", "GET", "https://x.test/search?order_by=y", 200),
	})
	sortB := Analyze([]models.Exchange{
		ex("bob", "GET", "https://x.test/search?order_by=y", 200),
		ex("alice", "GET", "https://x.test/search?sort_by=x", 200),
	})
	if !reflect.DeepEqual(sortA, sortB) {
		t.Fatalf("sort aggregation depends on order:\n%+v\n%+v", sortA, sortB)
	}
	deepA := Analyze([]models.Exchange{
		ex("alice", "GET", "https://x.test/search?filter[z][b][c]=1", 200),
		ex("bob", "GET", "https://x.test/search?filter[a][b][c]=1", 200),
	})
	deepB := Analyze([]models.Exchange{
		ex("bob", "GET", "https://x.test/search?filter[a][b][c]=1", 200),
		ex("alice", "GET", "https://x.test/search?filter[z][b][c]=1", 200),
	})
	if !reflect.DeepEqual(deepA, deepB) {
		t.Fatalf("deep aggregation depends on order:\n%+v\n%+v", deepA, deepB)
	}
	// The deepest parameter still wins over a many-keys
	// request, in either order.
	mixedA := Analyze([]models.Exchange{
		ex("alice", "GET", "https://x.test/search?filter[a]=1&filter[b]=2&filter[c]=3&filter[d]=4&filter[e]=5", 200),
		ex("bob", "GET", "https://x.test/search?filter[z][b][c]=1", 200),
	})
	mixedB := Analyze([]models.Exchange{
		ex("bob", "GET", "https://x.test/search?filter[z][b][c]=1", 200),
		ex("alice", "GET", "https://x.test/search?filter[a]=1&filter[b]=2&filter[c]=3&filter[d]=4&filter[e]=5", 200),
	})
	if !reflect.DeepEqual(mixedA, mixedB) {
		t.Fatalf("mixed deep/many aggregation depends on order:\n%+v\n%+v", mixedA, mixedB)
	}
	for _, e := range mixedA {
		if e.Verdict == VerdictDeepFilter && e.Param != "filter[z][b][c]" {
			t.Fatalf("deepest param lost: %+v", e)
		}
	}
}

func TestWave17BQuerySpellings(t *testing.T) {
	for _, tc := range []struct{ raw, verdict string }{
		{"https://x.test/products?ｑ=*", VerdictWildcard},
		{"https://x.test/products?ｆｉｌｔｅｒ[a][b][c]=1", VerdictDeepFilter},
		{"https://x.test/products?filter［a］［b］［c］=1", VerdictDeepFilter},
		{"https://x.test/products?ｓｏｒｔ=created", VerdictSort},
		{"https://x.test/search?q=＊", VerdictWildcard},
		{"https://x.test/search?q=％", VerdictWildcard},
		{"https://x.test/products?%20q%20=*", VerdictWildcard},
		{"https://x.test/products?q%C2%A0=*", VerdictWildcard},
		{"https://x.test/products?sort-by=created", VerdictSort},
		{"https://x.test/products?order-by=created", VerdictSort},
		{"https://x.test/products?search-term=*", VerdictWildcard},
		{"https://x.test/products?searchQuery=*", VerdictWildcard},
		{"https://x.test/search?q=(.*)", VerdictWildcard},
		{"https://x.test/search?q=(?:.*)", VerdictWildcard},
		{"https://x.test/search?q=(?s:.*)", VerdictWildcard},
		{"https://x.test/search?q=%5CA.*%5Cz", VerdictWildcard},
		{"https://x.test/search?q=%25_%25", VerdictWildcard},
		{"https://x.test/products?filter=%EF%BB%BF{\"a\":1,\"b\":2,\"c\":3,\"d\":4,\"e\":5}", VerdictDeepFilter},
		{"https://x.test/products?filter=%EF%BB%BF{\"a\":{\"b\":{\"c\":1}}}", VerdictDeepFilter},
	} {
		out := Analyze([]models.Exchange{ex("alice", "GET", tc.raw, 200)})
		if !verdicts(out)[tc.verdict] {
			t.Errorf("%q: %s missed: %+v", tc.raw, tc.verdict, out)
		}
	}
	// Negative controls: a lone SQL single-char wildcard
	// is length-bounded, and a real term containing a
	// grouped match-all shape is still a real search.
	for _, raw := range []string{
		"https://x.test/search?q=_",
		"https://x.test/search?q=widget(.*)",
		"https://x.test/products?research-term=*",
		"https://x.test/products?sorta=created",
	} {
		out := Analyze([]models.Exchange{ex("alice", "GET", raw, 200)})
		if verdicts(out)[VerdictWildcard] || verdicts(out)[VerdictSort] {
			t.Errorf("%q: invented a loud/sort verdict: %+v", raw, out)
		}
	}
}

func TestWave17BDetailPlainTokenParam(t *testing.T) {
	token := strings.Repeat("aB3", 12)
	e := Entry{Template: "/search", Method: "GET", Verdict: VerdictSort,
		Param: token, Hits: 1, Identities: []string{"alice"}, Statuses: []int{200}}
	if strings.Contains(e.Detail(), token) {
		t.Fatalf("hand-built entry leaked plain token param: %q", e.Detail())
	}
	// Plain schema names stay readable.
	e.Param = "sort_by"
	if !strings.Contains(e.Detail(), `"sort_by"`) {
		t.Fatalf("plain sort param mangled: %q", e.Detail())
	}
}
