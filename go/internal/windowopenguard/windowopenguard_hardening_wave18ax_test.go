package windowopenguard

import (
	"strings"
	"testing"
	"time"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave18 AX: parenthesised callees, comma-list and plain
// assignment aliases (including .bind), and literal
// concatenation folding all reach the real window.open;
// a property assignment or a non-open member does not.
func TestWave18AXCallAndAliasSpellings(t *testing.T) {
	loud := []string{
		`<script>(window.open)("https://partner.example.net/x")</script>`,
		`<script>(window).open("https://partner.example.net/x")</script>`,
		`<script>(window.open).call(window,"https://partner.example.net/x")</script>`,
		`<script>const x=1,o=window.open;o("https://partner.example.net/x")</script>`,
		`<script>let o;o=window.open;o("https://partner.example.net/x")</script>`,
		`<script>const o=window.open.bind(window);o("https://partner.example.net/x")</script>`,
		`<script>let w;w=window;w.open("https://partner.example.net/x")</script>`,
		`<script>window.open("https://partner"+".example.net/x")</script>`,
		`<script>window.open(("https://partner.example.net"+"/x"))</script>`,
		`<script>window.open("https://partner.example.net/x","_blank","noop"+"ener")</script>`,
	}
	for _, body := range loud[:9] {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body)})
		if !verdicts(entries)[VerdictCrossOriginNoNoopener].Loud {
			t.Errorf("body %q entries = %+v, want cross loud", body, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x", loud[9])})
	if _, ok := verdicts(entries)[VerdictProtected]; !ok {
		t.Errorf("concat features entries = %+v, want protected", entries)
	}
	quiet := []string{
		`<script>x.o=window.open;o("https://partner.example.net/x")</script>`,
		`<script>const o=window.open.foo;o("https://partner.example.net/x")</script>`,
		`<script>window.open("https://partner.example.net"+suffix)</script>`,
		`<script>foo(window.open)("https://partner.example.net/x")</script>`,
	}
	for _, body := range quiet[:2] {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/x", body)})
		if len(entries) != 0 {
			t.Errorf("body %q entries = %+v, want none", body, entries)
		}
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x", quiet[2])})
	if _, ok := verdicts(entries)[VerdictDynamicURL]; !ok {
		t.Errorf("glued concat entries = %+v, want dynamic", entries)
	}
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x", quiet[3])})
	if verdicts(entries)[VerdictCrossOriginNoNoopener].Loud {
		t.Errorf("foo(window.open)(...) entries = %+v, want not loud", entries)
	}
}

// A recorded Content-Type decides the surface: code-shaped
// JSON/plain/CSS text is data, a JS body is one script.
func TestWave18AXContentTypeSurface(t *testing.T) {
	body := `window.open("https://partner.example.net/x")`
	for _, ct := range []string{
		"application/json", "text/plain; charset=utf-8", "text/css",
	} {
		ex := page("https://app.example.test/x", body)
		ex.ResponseHeaders = []models.HeaderRecord{
			{Name: "Content-Type", Present: true, Value: ct}}
		if entries := Analyze([]models.Exchange{ex}); len(entries) != 0 {
			t.Errorf("ct %q entries = %+v, want none", ct, entries)
		}
	}
	ex := page("https://app.example.test/x", body)
	ex.ResponseHeaders = []models.HeaderRecord{
		{Name: "content-type", Present: true,
			Value: "application/javascript"}}
	if entries := Analyze([]models.Exchange{ex}); !verdicts(entries)[VerdictCrossOriginNoNoopener].Loud {
		t.Errorf("js ct entries = %+v, want cross loud", entries)
	}
}

// Thousands of alias uses stay linear: the reassignment
// check must not rescan the prefix for every use (this
// shape took tens of seconds before the fix).
func TestWave18AXAliasUsesLinear(t *testing.T) {
	body := "<script>const o=window.open;" +
		strings.Repeat(`o("https://partner.example.net/x");`, 6000) +
		"</script>"
	start := time.Now()
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/x", body)})
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("6000 alias uses took %v, want linear", elapsed)
	}
	if got := verdicts(entries)[VerdictCrossOriginNoNoopener].Hits; got != 6000 {
		t.Fatalf("hits = %d, want 6000 (%+v)", got, entries)
	}
	// A reassignment still cuts off later uses.
	body = `<script>const o=window.open;o("https://partner.example.net/x");` +
		`o=modal.open;o("https://partner.example.net/y")</script>`
	entries = Analyze([]models.Exchange{
		page("https://app.example.test/x", body)})
	if got := verdicts(entries)[VerdictCrossOriginNoNoopener].Hits; got != 1 {
		t.Fatalf("reassigned hits = %d, want 1 (%+v)", got, entries)
	}
}
