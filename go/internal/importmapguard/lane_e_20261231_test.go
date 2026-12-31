package importmapguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Lane E (2026-12-31): duplicate-key / host-folding /
// secret-label adversarial shapes.
func laneEImport(url, body string) []Entry {
	return Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		Status: 200, URL: url, ResponseBody: body}})
}

func TestLaneEDuplicateKeys(t *testing.T) {
	// JSON duplicate keys: last wins, as in the browser.
	cases := []struct{ body, verdict string }{
		{`<script type="importmap">{"imports":{"a":"/a.js"},"imports":{"a":"http://cdn.example.test/a.js"}}</script>`, VerdictHTTPTarget},
		{`<script type="importmap">{"imports":{"a":"http://cdn.example.test/a.js"},"imports":{"a":"/a.js"}}</script>`, VerdictSameOriginTarget},
		{`<script type="importmap">{"imports":{"a":"/a.js","a":"http://cdn.example.test/a.js"}}</script>`, VerdictHTTPTarget},
		{`<script type="importmap">{"scopes":{"/":{"a":"/a.js"}},"scopes":{"/":{"a":"http://cdn.example.test/a.js"}}}</script>`, VerdictHTTPTarget},
	}
	for _, c := range cases {
		got := laneEImport("https://app.example.test/app", c.body)
		if len(got) != 1 || got[0].Verdict != c.verdict {
			t.Errorf("duplicate key: %s -> %+v, want %s", c.body, got, c.verdict)
		}
	}
}

func TestLaneEIntegrityValueShapes(t *testing.T) {
	// An empty or non-string integrity value pins nothing:
	// it must not record the integrity cover shape. A
	// duplicate integrity key keeps its last value.
	for _, body := range []string{
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test/a.js":""}}</script>`,
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test/a.js":123}}</script>`,
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test/a.js":"sha384-AAAA","https://cdn.example.test/a.js":""}}</script>`,
	} {
		got := laneEImport("https://app.example.test/app", body)
		if len(got) != 1 || len(got[0].Shapes) != 1 ||
			got[0].Shapes[0] != "imports:https:cross-origin:no-integrity" {
			t.Errorf("empty/non-string integrity counted as cover: %s -> %+v", body, got)
		}
	}
	// Positive control: a real hash value still covers.
	got := laneEImport("https://app.example.test/app",
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test/a.js":"","https://cdn.example.test/a.js":"sha384-AAAA"}}</script>`)
	if len(got) != 1 || len(got[0].Shapes) != 1 ||
		got[0].Shapes[0] != "imports:https:cross-origin:integrity" {
		t.Errorf("real integrity cover lost: %+v", got)
	}
}

func TestLaneEHostFolding(t *testing.T) {
	// IPv6 spellings of one address are one origin.
	for _, c := range []struct{ page, target string }{
		{"https://[::1]/app", "https://[0:0:0:0:0:0:0:1]/a.js"},
		{"https://[2001:db8::1]/app", "https://[2001:0DB8:0000:0000:0000:0000:0000:0001]/a.js"},
	} {
		body := `<script type="importmap">{"imports":{"a":"` + c.target + `"}}</script>`
		got := laneEImport(c.page, body)
		if len(got) != 1 || got[0].Verdict != VerdictSameOriginTarget {
			t.Errorf("IPv6 folded host not same-origin: %s vs %s -> %+v", c.page, c.target, got)
		}
	}
	// A different IPv6 address stays cross-origin, and the
	// earlier foldings still hold (positive controls).
	got := laneEImport("https://[::1]/app",
		`<script type="importmap">{"imports":{"a":"https://[::2]/a.js"}}</script>`)
	if len(got) != 1 || got[0].Verdict != VerdictCrossOriginTarget {
		t.Errorf("different IPv6 pooled: %+v", got)
	}
	got = laneEImport("https://127.0.0.1/app",
		`<script type="importmap">{"imports":{"a":"https://0x7f000001/a.js"}}</script>`)
	if len(got) != 1 || got[0].Verdict != VerdictSameOriginTarget {
		t.Errorf("IPv4 hex folding regressed: %+v", got)
	}
}

func TestLaneESecretLabels(t *testing.T) {
	for _, label := range []string{
		"password=zzzqqq111", "session=zzzqqq111", "otp=zzzqqq111",
		"Bearer zzzqqq111", "api_key=zzzqqq111",
	} {
		got := Analyze([]models.Exchange{{IdentityLabel: label, Method: "GET",
			Status: 200, URL: "https://app.example.test/app",
			ResponseBody: `<script type="importmap">{"imports":{"a":"http://cdn.example.test/a.js"}}</script>`}})
		if len(got) != 1 {
			t.Fatalf("label %q: %+v", label, got)
		}
		joined := strings.Join(got[0].Identities, ",") + got[0].Detail()
		if strings.Contains(joined, "zzzqqq111") {
			t.Errorf("secret label value leaked for %q", label)
		}
	}
	got := laneEImport("https://app.example.test/app",
		`<script type="importmap">{"imports":{"a":"http://cdn.example.test/a.js"}}</script>`)
	if len(got) != 1 || len(got[0].Identities) != 1 || got[0].Identities[0] != "alice" {
		t.Fatalf("plain identity lost: %+v", got)
	}
}

func TestLaneEIntegrityAlgoAndResolvedDuplicate(t *testing.T) {
	// A hash token with an unknown algorithm pins
	// nothing; sha256/384/512 tokens (alone, spaced or
	// among others) cover.
	got := laneEImport("https://app.example.test/app",
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test/a.js":"sha999-AAAA"}}</script>`)
	if len(got) != 1 || len(got[0].Shapes) != 1 ||
		got[0].Shapes[0] != "imports:https:cross-origin:no-integrity" {
		t.Errorf("unknown-algo integrity counted as cover: %+v", got)
	}
	for _, value := range []string{"sha384-AAAA", " sha384-AAAA ", "sha256-AAAA sha384-BBBB"} {
		body := `<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test/a.js":"` + value + `"}}</script>`
		got = laneEImport("https://app.example.test/app", body)
		if len(got) != 1 || len(got[0].Shapes) != 1 ||
			got[0].Shapes[0] != "imports:https:cross-origin:integrity" {
			t.Errorf("valid integrity %q lost: %+v", value, got)
		}
	}
	// Duplicate integrity keys that resolve to the same
	// URL (unicode-escaped spelling): last value wins.
	got = laneEImport("https://app.example.test/app",
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test/a.js":"sha384-AAAA","https://cdn.example.test/\u0061.js":""}}</script>`)
	if len(got) != 1 || len(got[0].Shapes) != 1 ||
		got[0].Shapes[0] != "imports:https:cross-origin:no-integrity" {
		t.Errorf("resolved-duplicate integrity last-empty still covers: %+v", got)
	}
	got = laneEImport("https://app.example.test/app",
		`<script type="importmap">{"imports":{"a":"https://cdn.example.test/a.js"},"integrity":{"https://cdn.example.test/\u0061.js":"","https://cdn.example.test/a.js":"sha384-AAAA"}}</script>`)
	if len(got) != 1 || len(got[0].Shapes) != 1 ||
		got[0].Shapes[0] != "imports:https:cross-origin:integrity" {
		t.Errorf("resolved-duplicate integrity last-valid lost: %+v", got)
	}
}

func TestLaneEDetailSecretIdentity(t *testing.T) {
	e := Entry{Template: "/app", Method: "GET", Verdict: VerdictHTTPTarget,
		Hits: 1, Identities: []string{"password=zzzqqq111", "alice"},
		Statuses: []int{200}, Shapes: []string{"imports:http:cross-origin"}}
	if strings.Contains(e.Detail(), "zzzqqq111") {
		t.Errorf("hand-built Detail leaks secret identity")
	}
	if !strings.Contains(e.Detail(), "alice") {
		t.Errorf("hand-built Detail lost plain identity: %s", e.Detail())
	}
}

func TestLaneEDetailFieldScrubbing(t *testing.T) {
	e := Entry{Template: "/password=zzzqqq111", Method: "password=zzzqqq111",
		Verdict: VerdictHTTPTarget, Hits: 1, Identities: []string{"alice"},
		Statuses: []int{200}, Shapes: []string{"password=zzzqqq111"}}
	if strings.Contains(e.Detail(), "zzzqqq111") {
		t.Errorf("hand-built Detail leaks secret field")
	}
	// Positive control: a normal entry renders unchanged
	// in substance.
	got := laneEImport("https://app.example.test/app",
		`<script type="importmap">{"imports":{"a":"/a.js"},"\u0069mports":{"a":"http://cdn.example.test/a.js"}}</script>`)
	if len(got) != 1 || got[0].Verdict != VerdictHTTPTarget ||
		!strings.Contains(got[0].Detail(), "imports:http:cross-origin") {
		t.Errorf("duplicate unicode-escaped top key: %+v", got)
	}
}
