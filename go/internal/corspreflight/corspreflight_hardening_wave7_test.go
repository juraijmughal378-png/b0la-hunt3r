package corspreflight

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave7 (2026-12-20): deep JSON must not recurse unbounded,
// uppercase-X numeric entities decode, default-port /
// trailing-dot origin spellings still count as reflected,
// more origin parameter names are recognised, scheme-relative
// endpoints render sanely, and Detail skips empty identities.
func TestWave7DeepJSONBounded(t *testing.T) {
	deep := strings.Repeat("[", 20000) + strings.Repeat("]", 20000)
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/items", 200, deep, "ok")})
	if len(entries) != 0 {
		t.Fatalf("deep JSON entries=%+v", entries)
	}
	// A shallow origin beside a deep sibling still counts.
	body := `{"origin":"https://evil.example.test","x":` +
		strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + `}`
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/items", 200, body,
			"allowed https://evil.example.test")}))
	if e.Verdict != VerdictOriginParamReflected {
		t.Fatalf("shallow origin lost: %+v", e)
	}
}

func TestWave7ReflectionSpellings(t *testing.T) {
	cases := []struct{ name, url, body, resp string }{
		{"uppercase X entity", "https://api.example.test/i?origin=https://evil.example.test", "",
			"https:&#X2F;&#X2F;evil.example.test"},
		{"default port dropped", "https://api.example.test/i?origin=https://evil.example.test:443", "",
			"allowed https://evil.example.test end"},
		{"trailing dot dropped", "https://api.example.test/i?origin=https://evil.example.test.", "",
			"allowed https://evil.example.test end"},
		{"return_origin param", "https://api.example.test/i?return_origin=https://evil.example.test", "",
			"allowed https://evil.example.test end"},
		{"origin_host param", "https://api.example.test/i", "origin_host=evil.example.test",
			"allowed evil.example.test end"},
	}
	for _, c := range cases {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "GET", c.url, 200, c.body, c.resp)}))
		if e.Verdict != VerdictOriginParamReflected {
			t.Fatalf("%s: %+v", c.name, e)
		}
		if strings.Contains(e.Detail(), "evil.example") {
			t.Fatalf("%s: origin leaked in %q", c.name, e.Detail())
		}
	}
}

func TestWave7SchemeRelativeAndDetailEmptyIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "//api.example.test/items", 204, "", "")}))
	if e.Endpoint != "//api.example.test/items" {
		t.Fatalf("scheme-relative endpoint=%q", e.Endpoint)
	}
	d := Entry{Method: "OPTIONS", Endpoint: "https://api.example.test/items",
		Verdict: VerdictPreflightServed, Identities: []string{"", "alice"},
		Hits: 1, Statuses: []int{204}}.Detail()
	if strings.Contains(d, "(,") || strings.Contains(d, "( ;") {
		t.Fatalf("empty identity in detail: %q", d)
	}
}
