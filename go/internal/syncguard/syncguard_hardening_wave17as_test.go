package syncguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func w17asVerdicts(body, rawURL string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(rawURL, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

const w17asPage = "https://app.test/page"

// The registration parameter of a .then callback counts,
// for ready and for register(...), in every callback form.
func TestWave17ASThenCallbackTracking(t *testing.T) {
	for body, verdict := range map[string]string{
		`navigator.serviceWorker.ready.then(r=>r.sync.register('x'))`:                   VerdictRegister,
		`navigator.serviceWorker.ready.then((r)=>r.sync.register('x'))`:                 VerdictRegister,
		`navigator.serviceWorker.ready.then(function(r){r.periodicSync.register('x')})`: VerdictPeriodicRegister,
		`navigator.serviceWorker.register('/sw.js').then(r=>r.sync.register('x'))`:      VerdictRegister,
		`window.navigator.serviceWorker.ready.then(async r=>r.sync.register('x'))`:      VerdictRegister,
		`const {sync}=await navigator.serviceWorker.ready; sync.register('x')`:          VerdictRegister,
		`const {periodicSync:ps}=await navigator.serviceWorker.ready; ps.register('x')`: VerdictPeriodicRegister,
		`const s=(await navigator.serviceWorker.ready).sync; s.register('x')`:           VerdictRegister,
	} {
		if got := w17asVerdicts(body, w17asPage); got[verdict] != 1 || len(got) != 1 {
			t.Errorf("%q -> %v, want %s", body, got, verdict)
		}
	}
	// Destructuring the promise (no await) binds undefined.
	body := `const {sync}=navigator.serviceWorker.ready; sync.register('x')`
	if got := w17asVerdicts(body, w17asPage); len(got) != 0 {
		t.Errorf("unawaited destructure -> %v, want inert", got)
	}
}

// A tracked variable counts only after its binding and
// only while it has not been rebound; foo.r is a property,
// not the tracked r.
func TestWave17ASTrackedOrderAndRebinding(t *testing.T) {
	for _, body := range []string{
		`r.sync.register('x'); const r=navigator.serviceWorker.ready;`,
		`let r=navigator.serviceWorker.ready; r=other; r.sync.register('x')`,
		`let r=navigator.serviceWorker.ready; r++; r.sync.register('x')`,
		`let r=navigator.serviceWorker.ready; foo.r.sync.register('x')`,
		`navigator.serviceWorker.ready.then(r=>{r=other; r.sync.register('x')})`,
	} {
		if got := w17asVerdicts(body, w17asPage); len(got) != 0 {
			t.Errorf("%q -> %v, want inert", body, got)
		}
	}
	// Comparisons are not rebinding.
	body := `let r=navigator.serviceWorker.ready; if(r==other){} r.sync.register('x')`
	if got := w17asVerdicts(body, w17asPage); got[VerdictRegister] != 1 {
		t.Errorf("comparison -> %v, want register", got)
	}
}

// A locally bound SyncManager (parameter, arrow parameter,
// destructured from a non-global) shadows the platform
// interface; destructuring window does not.
func TestWave17ASManagerShadowing(t *testing.T) {
	for _, body := range []string{
		`function f(SyncManager){return SyncManager}`,
		`const f=(SyncManager)=>SyncManager`,
		`const f=SyncManager=>SyncManager`,
		`const {SyncManager}=foo; SyncManager`,
		`try{}catch(SyncManager){SyncManager}`,
	} {
		if got := w17asVerdicts(body, w17asPage); len(got) != 0 {
			t.Errorf("%q -> %v, want inert", body, got)
		}
		if got := w17asVerdicts(body, "http://app.test/page"); len(got) != 0 {
			t.Errorf("http %q -> %v, want inert (no loud FP)", body, got)
		}
	}
	body := `const {SyncManager}=window; SyncManager`
	if got := w17asVerdicts(body, w17asPage); got[VerdictManager] < 1 {
		t.Errorf("window destructure -> %v, want manager", got)
	}
	// top/parent are global objects too.
	for body, verdict := range map[string]string{
		`top.SyncManager`:      VerdictManager,
		`parent.SyncManager`:   VerdictManager,
		`'SyncManager' in top`: VerdictManager,
		`const r=top.navigator.serviceWorker.ready; r.sync.register('x')`: VerdictRegister,
	} {
		if got := w17asVerdicts(body, w17asPage); got[verdict] != 1 {
			t.Errorf("%q -> %v, want %s", body, got, verdict)
		}
	}
}

// Hex/octal-escaped spellings carry no plain keyword
// fragment; the prefilter and the literal decoder must
// both see through them.
func TestWave17ASEscapedSpellings(t *testing.T) {
	for body, verdict := range map[string]string{
		`'\x53\x79ncManager' in window`:          VerdictManager,
		`'\123\171ncManager' in window`:          VerdictManager,
		`reg['s\x79nc'].register('x')`:           VerdictRegister,
		`reg['\163ync'].register('x')`:           VerdictRegister,
		"reg\v.\vsync\v.\vregister('x')":         VerdictRegister,
		`x++ / 2; reg.sync.register('x'); y=/a/`: VerdictRegister,
	} {
		if got := w17asVerdicts(body, w17asPage); got[verdict] != 1 || len(got) != 1 {
			t.Errorf("%q -> %v, want %s", body, got, verdict)
		}
	}
}

// Empty identity labels do not aggregate as a blank
// identity, and format characters cannot ride the
// template into a rendered detail.
func TestWave17ASEmptyIdentityAndTemplate(t *testing.T) {
	out := Analyze([]models.Exchange{
		{Method: "GET", Status: 200, URL: w17asPage,
			ResponseBody: `reg.sync.register('x')`},
		{IdentityLabel: " alice ", Method: "GET", Status: 200,
			URL: w17asPage, ResponseBody: `reg.sync.register('x')`},
	})
	if len(out) != 1 || len(out[0].Identities) != 1 ||
		out[0].Identities[0] != "alice" {
		t.Fatalf("identities = %+v", out)
	}
	out = Analyze([]models.Exchange{
		ex("https://app.test/a%E2%80%AEb", `reg.sync.register('x')`)})
	if len(out) != 1 || strings.Contains(out[0].Template, "\u202e") ||
		strings.Contains(out[0].Detail(), "\u202e") {
		t.Fatalf("template carries Cf: %+v", out)
	}
}

// Pathologically nested templates and inert containers
// complete without quadratic matching-brace scans.
func TestWave17ASBoundedNesting(t *testing.T) {
	nested := strings.Repeat("`${", 8000) + "`x`" +
		strings.Repeat("}`", 8000) + `;reg.sync.register('x')`
	_ = w17asVerdicts(nested, w17asPage) // must simply complete
	inert := strings.Repeat("<template><script>", 2000) +
		`reg.sync.register('x')`
	_ = w17asVerdicts(inert, w17asPage)
	// A body-length identifier must not make word
	// tracking quadratic.
	long := strings.Repeat("x", 100000) + `;reg.sync.register('x')`
	if got := w17asVerdicts(long, w17asPage); got[VerdictRegister] != 1 {
		t.Errorf("long identifier -> %v, want register", got)
	}
}
