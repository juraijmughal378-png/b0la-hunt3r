package batteryguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave13Verdicts(body string) map[string]int {
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/x", Status: 200, ResponseBody: body}})
	out := map[string]int{}
	for _, e := range entries {
		out[e.Verdict] += e.Hits
	}
	return out
}

// .call/.apply and an immediately-invoked .bind execute
// getBattery; a bound alias is judged when called, and
// a never-called bind stays inert.
func TestWave13CallApplyBind(t *testing.T) {
	for _, body := range []string{
		`<script>navigator.getBattery.call(navigator)</script>`,
		`<script>navigator.getBattery.apply(navigator, [])</script>`,
		`<script>navigator.getBattery.bind(navigator)()</script>`,
		`<script>const gb=navigator.getBattery.bind(navigator); gb()</script>`,
		`<script>const gb=navigator.getBattery; gb.call(navigator)</script>`,
	} {
		if wave13Verdicts(body)[VerdictGetBattery] == 0 {
			t.Fatalf("call/apply/bind spelling missed: %s", body)
		}
	}
	if got := wave13Verdicts(
		`<script>const gb=navigator.getBattery.bind(navigator)</script>`); len(got) != 0 {
		t.Fatalf("never-called bind flagged: %+v", got)
	}
}

// A navigator alias carries the same shapes as navigator
// itself; binding a member of navigator does not.
func TestWave13NavigatorAlias(t *testing.T) {
	for _, body := range []string{
		`<script>const nav=navigator; nav.getBattery()</script>`,
		`<script>const nav=window.navigator; nav.getBattery()</script>`,
		`<script>const nav=navigator; 'getBattery' in nav</script>`,
		`<script>const nav=navigator; const {getBattery:gb}=nav; gb()</script>`,
		`<script>const nav=navigator; const gb=nav.getBattery; gb()</script>`,
	} {
		if wave13Verdicts(body)[VerdictGetBattery] == 0 {
			t.Fatalf("navigator-alias spelling missed: %s", body)
		}
	}
	event := `<script>const nav=navigator; nav.getBattery().then(b=>b.addEventListener('levelchange',h))</script>`
	if wave13Verdicts(event)[VerdictChangeEvent] == 0 {
		t.Fatalf("navigator-alias change event missed")
	}
	if got := wave13Verdicts(
		`<script>const nav=navigator.foo; nav.getBattery()</script>`); len(got) != 0 {
		t.Fatalf("member-bound alias flagged: %+v", got)
	}
}

// Literal concatenation splits the keyword past the
// prefilter when whitespace, comments or template
// literals sit around the +.
func TestWave13ConcatPrefilter(t *testing.T) {
	for _, body := range []string{
		"<script>navigator[`getBat`+`tery`]()</script>",
		`<script>navigator['getBat' /*x*/ + 'tery']()</script>`,
		`<script>navigator['getBat' + 'tery']()</script>`,
		"<script>navigator['getBat' //x\n + 'tery']()</script>",
	} {
		if wave13Verdicts(body)[VerdictGetBattery] == 0 {
			t.Fatalf("concatenated spelling missed: %q", body)
		}
	}
	if got := wave13Verdicts(
		`<script>const s='a' + 'b'; console.log(s)</script>`); len(got) != 0 {
		t.Fatalf("benign concatenation flagged: %+v", got)
	}
}

// A BatteryManager parameter shadows the platform
// interface for bare references; a default value that
// references it, and the window-qualified spelling, do
// not shadow.
func TestWave13ManagerParamShadow(t *testing.T) {
	for _, body := range []string{
		`<script>function f(BatteryManager){ return typeof BatteryManager }</script>`,
		`<script>function f(x, BatteryManager){ return typeof BatteryManager }</script>`,
		`<script>const f=(BatteryManager)=>typeof BatteryManager</script>`,
		`<script>const f=BatteryManager=>typeof BatteryManager</script>`,
		`<script>try{}catch(BatteryManager){ typeof BatteryManager }</script>`,
	} {
		if got := wave13Verdicts(body); len(got) != 0 {
			t.Fatalf("parameter-shadowed BatteryManager flagged: %s %+v", body, got)
		}
	}
	for _, body := range []string{
		`<script>function f(x=BatteryManager){ return typeof BatteryManager }</script>`,
		`<script>function f(BatteryManager){ return typeof window.BatteryManager }</script>`,
	} {
		if wave13Verdicts(body)[VerdictManager] == 0 {
			t.Fatalf("platform BatteryManager missed: %s", body)
		}
	}
}

// A BatteryManager bound through a function alias keeps
// its change-event shapes.
func TestWave13FnAliasEvents(t *testing.T) {
	for _, body := range []string{
		`<script>const gb=navigator.getBattery; gb().then(b=>b.addEventListener('levelchange',h))</script>`,
		`<script>const gb=navigator.getBattery; const b=await gb(); b.onchargingchange=h</script>`,
	} {
		if wave13Verdicts(body)[VerdictChangeEvent] == 0 {
			t.Fatalf("function-alias change event missed: %s", body)
		}
	}
}

// javascript: URLs and iframe srcdoc documents execute;
// other schemes and quoted code stay inert, and no code
// or secret from them is recorded.
func TestWave13JavascriptURLAndSrcdoc(t *testing.T) {
	for _, body := range []string{
		`<a href="javascript:navigator.getBattery()">x</a>`,
		`<a href="  JaVaScRiPt:navigator.getBattery()">x</a>`,
		`<a href="javascript:navigator%2EgetBattery()">x</a>`,
		`<form action="javascript:navigator.getBattery()"></form>`,
		`<iframe srcdoc="<script>navigator.getBattery()</script>"></iframe>`,
	} {
		if wave13Verdicts(body)[VerdictGetBattery] == 0 {
			t.Fatalf("executable attribute missed: %s", body)
		}
	}
	for _, body := range []string{
		`<a href="https://example.test/navigator.getBattery()">x</a>`,
		`<a href="data:text/html,navigator.getBattery()">x</a>`,
		`<iframe srcdoc="navigator.getBattery()"></iframe>`,
	} {
		if got := wave13Verdicts(body); len(got) != 0 {
			t.Fatalf("inert attribute flagged: %s %+v", body, got)
		}
	}
	entries := Analyze([]models.Exchange{{IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/x", Status: 200,
		ResponseBody: `<a href="javascript:navigator.getBattery();steal('SECRETVALUE')">x</a>`}})
	if len(entries) != 1 || strings.Contains(entries[0].Detail(), "SECRETVALUE") {
		t.Fatalf("javascript: code leaked: %+v", entries)
	}
}
