package batteryguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave43Verdicts(body string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{
		ex("https://app.example.test/x", body),
	}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

// Reviewer second pass: a keyword spelled entirely with
// hex or legacy octal string escapes carries no plain
// fragment and no \u, yet still names getBattery. The
// same octal spelling in a template literal is a syntax
// error in browsers and stays inert.
func TestWave43EscapedKeywordSpellings(t *testing.T) {
	for _, body := range []string{
		`<script>navigator['\x67\x65\x74\x42\x61\x74\x74\x65\x72\x79']()</script>`,
		`<script>navigator['\147\145\164\102\141\164\164\145\162\171']()</script>`,
	} {
		if got := wave43Verdicts(body); got[VerdictGetBattery] != 1 {
			t.Errorf("escaped keyword %q: %v", body, got)
		}
	}
	inert := "<script>navigator[`\\147\\145\\164\\102\\141\\164\\164\\145\\162\\171`]()</script>"
	if got := wave43Verdicts(inert); len(got) != 0 {
		t.Errorf("template octal escape flagged: %v", got)
	}
}

// getBattery destructured from navigator (or a tracked
// navigator alias) binds wherever it sits in the pattern,
// quoted/computed keys included; a renamed other property
// or a nested pattern binds no function.
func TestWave43DestructurePositions(t *testing.T) {
	for _, body := range []string{
		`<script>const {userAgent, getBattery: gb} = navigator; gb()</script>`,
		`<script>const {userAgent, getBattery} = window.navigator; getBattery()</script>`,
		`<script>const {'getBattery': gb, userAgent} = navigator; gb()</script>`,
		`<script>const nav = navigator; const {userAgent, getBattery} = nav; getBattery()</script>`,
	} {
		if got := wave43Verdicts(body); got[VerdictGetBattery] != 1 {
			t.Errorf("destructured shape %q: %v", body, got)
		}
	}
	for _, body := range []string{
		`<script>const {foo: getBattery} = navigator; getBattery()</script>`,
		`<script>const {getBattery: {level}} = navigator; getBattery()</script>`,
		`<script>const {x = getBattery} = navigator; getBattery()</script>`,
	} {
		if got := wave43Verdicts(body); len(got) != 0 {
			t.Errorf("non-binding destructure flagged %q: %v", body, got)
		}
	}
}

// A parenthesised await still binds the BatteryManager,
// while a member read through the grouping parens binds
// the member, not the manager.
func TestWave43ParenthesisedAwait(t *testing.T) {
	body := `<script>const b = (await navigator.getBattery()); b.onlevelchange = f</script>`
	if got := wave43Verdicts(body); got[VerdictChangeEvent] != 1 {
		t.Errorf("parenthesised await alias: %v", got)
	}
	body = `<script>const b = (await navigator.getBattery()).level; b.onlevelchange = f</script>`
	if got := wave43Verdicts(body); got[VerdictChangeEvent] != 0 ||
		got[VerdictGetBattery] != 1 {
		t.Errorf("member through parens flagged as manager: %v", got)
	}
}

// An iframe/frame src javascript: URL executes in the
// frame; a script src javascript: URL does not.
func TestWave43FrameJavascriptSrc(t *testing.T) {
	for _, body := range []string{
		`<iframe src="javascript:navigator.getBattery()"></iframe>`,
		`<frameset><frame src="javascript:navigator.getBattery()"></frameset>`,
	} {
		if got := wave43Verdicts(body); got[VerdictGetBattery] != 1 {
			t.Errorf("frame javascript: src %q: %v", body, got)
		}
	}
	if got := wave43Verdicts(
		`<script src="javascript:navigator.getBattery()"></script>`); len(got) != 0 {
		t.Errorf("script javascript: src flagged: %v", got)
	}
}

// An empty identity label records no identity at all,
// rather than one empty string.
func TestWave43EmptyIdentity(t *testing.T) {
	got := Analyze([]models.Exchange{{
		Method: "GET", URL: "https://app.example.test/x", Status: 200,
		ResponseBody: "<script>navigator.getBattery()</script>",
	}})
	if len(got) != 1 || len(got[0].Identities) != 0 {
		t.Fatalf("empty identity recorded: %+v", got)
	}
}
