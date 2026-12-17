package pageable

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave 58 hardening. Bugs confirmed failing before the fix:
//  1. Matrix parameters (;jsessionid=...) rode verbatim into
//     templates — session values leaked and each session
//     split the aggregation. Same for name=value and
//     user:secret path segments, and for double-encoded
//     matrix spellings (%253B...%253D...).
//  2. A padded method (" get ") was skipped entirely and
//     padded/newline identities split aggregation and
//     injected extra lines into Detail().
//  3. Equal maxima under different parameter spellings
//     (LIMIT vs size) kept whichever Param arrived first,
//     so reversed input changed Param/Detail.
//  4. An empty/whitespace cursor parameter counted as
//     paging and suppressed the unpaged verdicts.

func wave58Rendered(entries []Entry) string {
	s := fmt.Sprintf("%+v", entries)
	for _, e := range entries {
		s += e.Detail()
	}
	return s
}

func TestWave58MatrixAndSessionValuesNeverInTemplate(t *testing.T) {
	secret := "SESSSECRET123"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h/v1/orders;jsessionid="+secret+"?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/orders;jsessionid=OTHERSESSION9?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/orders?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/orders%3Bjsessionid%3D"+secret+"?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/orders%253Bjsessionid%253D"+secret+"?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/;jsessionid="+secret+"/items?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/reset/token=abc123secret?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/user:"+secret+"/orders?limit=5000", 200, `[]`),
	})
	rendered := wave58Rendered(entries)
	for _, leak := range []string{secret, "OTHERSESSION9", "abc123secret", "jsessionid"} {
		if strings.Contains(rendered, leak) {
			t.Fatalf("session/matrix value %q in report: %s", leak, rendered)
		}
	}
	// All five orders spellings aggregate onto one template.
	found := false
	for _, e := range entries {
		if e.Template == "/v1/orders" {
			found = true
			if e.Hits != 5 {
				t.Fatalf("orders hits=%d, want 5 aggregated: %+v", e.Hits, entries)
			}
		}
		if strings.ContainsAny(e.Template, ";=") {
			t.Fatalf("matrix/equals residue in template %q", e.Template)
		}
	}
	if !found {
		t.Fatalf("no /v1/orders entry: %+v", entries)
	}
	// Benign colon route word (no digit/token suffix) survives.
	benign := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h/v1/filter/status:active?limit=5000", 200, `[]`),
	})
	if len(benign) != 1 || benign[0].Template != "/v1/filter/status:active" {
		t.Fatalf("benign colon segment mangled: %+v", benign)
	}
}

func TestWave58IdentityMethodPaddingAndDetailInjection(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex(" alice ", " get ", "https://h/v1/orders?limit=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/orders?limit=5000", 200, `[]`),
		ex("\talice\r\n", "GeT", "https://h/v1/orders?limit=5000", 200, `[]`),
		ex("bob\nFAKE-LINE: pageable_large_page_served", "GET", "https://h/v1/orders?limit=5000", 200, `[]`),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 4 {
		t.Fatalf("padded method/identity split: %+v", entries)
	}
	if !reflect.DeepEqual(entries[0].Identities, []string{"alice", "bobFAKE-LINE: pageable_large_page_served"}) {
		t.Fatalf("identities=%q, want padding/control stripped and aggregated", entries[0].Identities)
	}
	if strings.ContainsAny(entries[0].Detail(), "\n\r") {
		t.Fatalf("Detail line injection: %q", entries[0].Detail())
	}
	// Even a manually built Entry cannot inject via Detail.
	manual := Entry{Verdict: VerdictLargePage, Param: "limit\nFAKE", MaxPageSize: 5000,
		Hits: 1, Identities: []string{" alice\nFAKE"}, Statuses: []int{200}}
	if strings.ContainsAny(manual.Detail(), "\n\r") {
		t.Fatalf("manual Detail injection: %q", manual.Detail())
	}
}

func TestWave58ParamCanonicalTieDeterministicAndLookalikesQuiet(t *testing.T) {
	// Encoded / differently-cased spellings are recognised
	// and reported under the canonical lowercase name.
	for _, u := range []string{
		"https://h/v1/orders?LIMIT=5000",
		"https://h/v1/orders?%4c%69%6d%69%74=5000",
		"https://h/v1/orders?PageSize=5000",
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, `[]`)})
		if len(entries) != 1 || entries[0].Param != strings.ToLower(entries[0].Param) {
			t.Fatalf("%s: entries=%+v, want canonical lowercase Param", u, entries)
		}
	}
	// Equal maxima: smallest canonical name wins, either order.
	fwd := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h/v1/orders?LIMIT=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/orders?size=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/items?skip=20000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/items?offset=20000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/things?pagenumber=150", 200, `[]`),
		ex("alice", "GET", "https://h/v1/things?page=150", 200, `[]`),
	})
	revInput := []models.Exchange{
		ex("alice", "GET", "https://h/v1/things?page=150", 200, `[]`),
		ex("alice", "GET", "https://h/v1/things?pagenumber=150", 200, `[]`),
		ex("alice", "GET", "https://h/v1/items?offset=20000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/items?skip=20000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/orders?size=5000", 200, `[]`),
		ex("alice", "GET", "https://h/v1/orders?LIMIT=5000", 200, `[]`),
	}
	if rev := Analyze(revInput); !reflect.DeepEqual(rev, fwd) {
		t.Fatalf("reversed tie input differs:\n fwd=%+v\n rev=%+v", fwd, rev)
	}
	for _, e := range fwd {
		want := map[string]string{"/v1/orders": "limit", "/v1/items": "offset", "/v1/things": "page"}[e.Template]
		if e.Param != want {
			t.Fatalf("template %s Param=%q, want %q", e.Template, e.Param, want)
		}
	}
	// Lookalikes stay quiet: padded/bracket/NUL/fullwidth
	// names, semicolon-joined pairs, junk-suffixed values.
	for _, u := range []string{
		"https://h/v1/orders?%20limit%20=5000",
		"https://h/v1/orders?limit[]=5000",
		"https://h/v1/orders?page[size]=5000",
		"https://h/v1/orders?limit%00=5000",
		"https://h/v1/orders?limitations=5000",
		"https://h/v1/orders?x-limit=5000",
		"https://h/v1/orders?a=1;limit=5000",
		"https://h/v1/orders?limit=5000junk",
		"https://h/v1/orders?limit=5e3",
		"https://h/v1/orders?limit=5000%00",
		"https://h/v1/orders?ｌｉｍｉｔ=5000",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, `[]`)}); len(entries) != 0 {
			t.Errorf("lookalike %s flagged: %+v", u, entries)
		}
	}
}

func TestWave58EmptyCursorIsNotPaging(t *testing.T) {
	for _, q := range []string{"cursor=", "cursor=%20%20", "after=", "next_cursor=%09"} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", "https://h/v1/orders?"+q, 200, hardeningList(11)),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictListUnpaged {
			t.Errorf("empty cursor ?%s suppressed unpaged verdict: %+v", q, entries)
		}
	}
	// A real cursor value still counts as paging, and a
	// lookalike name does not suppress anything.
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h/v1/orders?cursor=abc123", 200, hardeningList(11)),
	}); len(entries) != 0 {
		t.Errorf("real cursor flagged unpaged: %+v", entries)
	}
	if entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://h/v1/orders?cursors=abc123", 200, hardeningList(11)),
	}); len(entries) != 1 {
		t.Errorf("lookalike cursors= suppressed verdict: %+v", entries)
	}
}

func TestWave58BoundaryAndOverflowValues(t *testing.T) {
	loud := []struct{ url, verdict string }{
		{"https://h/v1/orders?limit=" + strings.Repeat("9", 40), VerdictLargePage},
		{"https://h/v1/orders?offset=" + strings.Repeat("9", 40), VerdictDeepOffset},
		{"https://h/v1/orders?page=" + strings.Repeat("9", 40), VerdictDeepOffset},
		{"https://h/v1/orders?limit=0001000", VerdictLargePage},
		{"https://h/v1/orders?limit=%2B1000", VerdictLargePage},
		{"https://h/v1/orders?limit=%201000%20", VerdictLargePage},
	}
	for _, c := range loud {
		entries := Analyze([]models.Exchange{ex("alice", "GET", c.url, 200, `[]`)})
		if len(entries) != 1 || entries[0].Verdict != c.verdict {
			t.Errorf("%s: entries=%+v, want %s", c.url, entries, c.verdict)
		}
	}
	// Negative overflow / huge negative is a validation
	// shape, never a huge page (and never wraps positive).
	for _, u := range []string{
		"https://h/v1/orders?limit=-" + strings.Repeat("9", 40),
		"https://h/v1/orders?offset=-10000",
		"https://h/v1/orders?page=-100",
	} {
		if entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200, `[]`)}); len(entries) != 0 {
			t.Errorf("negative %s flagged: %+v", u, entries)
		}
	}
}

func TestWave58HugeMalformedBoundedAndNoLeak(t *testing.T) {
	secret := "canarysecretvalue123"
	var sb strings.Builder
	sb.WriteString("https://user:" + secret + "@h/v1/orders?")
	for i := 0; i < 10000; i++ {
		fmt.Fprintf(&sb, "lookalike%d=%s&", i, secret)
	}
	sb.WriteString("limit=" + strings.Repeat("9", 200000) + "&token=" + secret + "#" + secret)
	deep := strings.Repeat("[", 100000) + strings.Repeat("]", 100000)
	input := []models.Exchange{
		ex("alice", "GET", sb.String(), 200, `[{"note":"`+secret+`"}]`),
		ex("alice", "GET", "https://h/v1/deep", 200, deep),
		ex("alice", "GET", "https://h/v1/orders?limit=5000", 200, hardeningList(11)),
		ex("alice", "GET", "://malformed ?limit=5000", 200, `[]`),
		ex("alice", "GET", "", 200, hardeningList(11)),
	}
	start := time.Now()
	entries := Analyze(input)
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("huge/malformed input took %v", elapsed)
	}
	if strings.Contains(wave58Rendered(entries), secret) {
		t.Fatalf("secret leaked: %s", wave58Rendered(entries))
	}
	// Reversed input yields identical output.
	rev := make([]models.Exchange, len(input))
	for i, e := range input {
		rev[len(input)-1-i] = e
	}
	if got := Analyze(rev); !reflect.DeepEqual(got, entries) {
		t.Fatalf("reversed huge input differs:\n %+v\n %+v", entries, got)
	}
}
