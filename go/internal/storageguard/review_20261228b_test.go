package storageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: frame qualifiers reach the same
// storage. top/parent/frames/opener and indexed frame
// windows (frames[0], window[0], top[0][1]) are Window
// objects, so top.localStorage and
// frames[0].localStorage are the origin's localStorage,
// but the qualifier set only knew
// window/globalThis/self in dot form and every frame
// spelling — including a loud sensitive-key write —
// was missed.
func TestReview20261228bFrameQualifiers(t *testing.T) {
	mk := func(body string) []Entry {
		return Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://app.example.test/x", ResponseBody: body,
		}})
	}
	for _, code := range []string{
		`top.localStorage.setItem("auth_token", v);`,
		`parent.localStorage.setItem("auth_token", v);`,
		`frames.localStorage.setItem("auth_token", v);`,
		`frames[0].localStorage.setItem("auth_token", v);`,
		`opener.localStorage.setItem("auth_token", v);`,
		`window[0].localStorage.setItem("auth_token", v);`,
		`window.top.localStorage.setItem("auth_token", v);`,
		`window.frames[0].localStorage.setItem("auth_token", v);`,
		`top[0][1].localStorage.setItem("auth_token", v);`,
		`frames[0].top.localStorage.setItem("auth_token", v);`,
		`const s = frames[0].localStorage; s.setItem("auth_token", v);`,
		`const w = frames[0]; w.localStorage.setItem("auth_token", v);`,
		`const {localStorage: ls} = top; ls.setItem("auth_token", v);`,
		`const {localStorage: ls} = frames[0]; ls.setItem("auth_token", v);`,
		`frames[0].localStorage.auth_token = v;`,
		`Reflect.deleteProperty(frames[0].localStorage, "theme");`,
	} {
		got := mk(code)
		wantVerdict, wantLoud := VerdictLocalSensitiveKey, true
		if code == `Reflect.deleteProperty(frames[0].localStorage, "theme");` {
			wantVerdict, wantLoud = VerdictStorageUse, false
		}
		if len(got) != 1 || got[0].Verdict != wantVerdict ||
			got[0].Loud != wantLoud || got[0].Hits != 1 {
			t.Errorf("frame qualifier %q: %+v, want one %s loud=%v",
				code, got, wantVerdict, wantLoud)
		}
	}
	// Quiet controls: a plain key through a frame and a
	// session sensitive key through the opener stay quiet;
	// a delete through a frame is the quiet delete shape.
	got := mk(`frames[0].localStorage.setItem("theme", v);`)
	if len(got) != 1 || got[0].Verdict != VerdictStorageUse || got[0].Loud {
		t.Errorf("quiet frame control: %+v", got)
	}
	got = mk(`opener.sessionStorage.setItem("auth_token", v);`)
	if len(got) != 1 || got[0].Verdict != VerdictSessionSensitiveKey || got[0].Loud {
		t.Errorf("quiet session control: %+v", got)
	}
	got = mk(`delete frames[0].localStorage.token;`)
	if len(got) != 1 || got[0].Verdict != VerdictStorageUse || got[0].Loud ||
		len(got[0].Shapes) != 1 ||
		got[0].Shapes[0] != "localStorage:delete:token-key" {
		t.Errorf("frame delete: %+v", got)
	}
	// Positive controls: plain loud stays loud, plain
	// quiet stays quiet.
	got = mk(`localStorage.setItem("auth_token", v);`)
	if len(got) != 1 || got[0].Verdict != VerdictLocalSensitiveKey || !got[0].Loud {
		t.Errorf("loud control: %+v", got)
	}
	got = mk(`localStorage.setItem("theme", v);`)
	if len(got) != 1 || got[0].Verdict != VerdictStorageUse || got[0].Loud {
		t.Errorf("quiet control: %+v", got)
	}
	// Lookalikes and shadowed frame bindings stay silent.
	for _, code := range []string{
		`foo.top.localStorage.setItem("auth_token", v);`,
		`foo.frames[0].localStorage.setItem("auth_token", v);`,
		`foo.opener.localStorage.setItem("auth_token", v);`,
		`mytop.localStorage.setItem("auth_token", v);`,
		`foo[0].localStorage.setItem("auth_token", v);`,
		`let top = {localStorage:{setItem(){}}}; top.localStorage.setItem("auth_token", v);`,
		`let frames = [{localStorage:{setItem(){}}}]; frames[0].localStorage.setItem("auth_token", v);`,
		`const parent = {}; parent.localStorage.setItem("auth_token", v);`,
		`function f(opener) { opener.localStorage.setItem("auth_token", v); }`,
	} {
		if got := mk(code); len(got) != 0 {
			t.Errorf("lookalike %q: %+v, want none", code, got)
		}
	}
}
