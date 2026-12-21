package geolocationguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 21: empty identity, Detail injection from a
// hand-built entry, call/apply spellings, nested
// destructuring.

func w21Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w21HTTPS = "https://app.example.test/x"

// An empty identity label records no identity at all, not
// a one-element list holding the empty string.
func TestWave21EmptyIdentityNotRecorded(t *testing.T) {
	got := Analyze([]models.Exchange{
		{IdentityLabel: "", Method: "GET", Status: 200, URL: w21HTTPS,
			ResponseBody: `<script>navigator.geolocation.getCurrentPosition(f)</script>`},
		{IdentityLabel: " \u200b", Method: "GET", Status: 200, URL: w21HTTPS,
			ResponseBody: `<script>navigator.geolocation.getCurrentPosition(f)</script>`},
	})
	if len(got) != 1 || got[0].Hits != 2 || len(got[0].Identities) != 0 {
		t.Fatalf("entries = %+v, want 2 hits and no identities", got)
	}
}

// Detail must not carry control/format/line-separator
// characters even from a hand-built entry.
func TestWave21DetailInjectionCleaned(t *testing.T) {
	d := Entry{Template: "/x\u202eFAKE", Method: "GE\nT",
		Verdict: VerdictInsecureContext, Hits: 1,
		Identities: []string{"bob\u2028FAKE loud"},
		Shapes:     []string{"geolocation.watchPosition\u200b"}}.Detail()
	if strings.ContainsAny(d, "\n\u202e\u2028\u200b") {
		t.Fatalf("detail carries injection characters: %q", d)
	}
}

// call/apply on the method (direct or via a method alias)
// still invokes it; bind alone does not.
func TestWave21CallApplySpellings(t *testing.T) {
	for _, body := range []string{
		`<script>navigator.geolocation.getCurrentPosition.call(navigator.geolocation, f)</script>`,
		`<script>navigator.geolocation.watchPosition.apply(navigator.geolocation, [f])</script>`,
		`<script>const gcp = navigator.geolocation.getCurrentPosition; gcp.call(navigator.geolocation, f)</script>`,
		`<script>const geo = navigator.geolocation; geo.clearWatch.call(geo, id)</script>`,
	} {
		got := w21Verdicts(body, w21HTTPS)
		total := 0
		for _, n := range got {
			total += n
		}
		if total != 1 {
			t.Errorf("call/apply shape %q: %v", body, got)
		}
	}
	if got := w21Verdicts(
		`<script>const gcp = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation)</script>`,
		w21HTTPS); len(got) != 0 {
		t.Errorf("bind without a call flagged: %v", got)
	}
	if got := w21Verdicts(
		`<script>foo.getCurrentPosition.call(foo, f)</script>`, w21HTTPS); len(got) != 0 {
		t.Errorf("lookalike call flagged: %v", got)
	}
}

// A method destructured through the geolocation object in
// one pattern still inventories when called bare.
func TestWave21NestedDestructure(t *testing.T) {
	for _, body := range []string{
		`<script>const {geolocation: {getCurrentPosition}} = navigator; getCurrentPosition(f)</script>`,
		`<script>const {geolocation: {watchPosition: wp}} = window.navigator; wp(f)</script>`,
	} {
		got := w21Verdicts(body, w21HTTPS)
		total := 0
		for _, n := range got {
			total += n
		}
		if total != 1 {
			t.Errorf("nested destructure %q: %v", body, got)
		}
	}
	if got := w21Verdicts(
		`<script>const {geolocation: {getCurrentPosition: gcp}} = foo; gcp(f)</script>`,
		w21HTTPS); len(got) != 0 {
		t.Errorf("lookalike nested destructure flagged: %v", got)
	}
}
