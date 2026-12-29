package storageguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening 2026-12-29: document.defaultView is the
// Window object, so storage reached through it is the
// origin's storage; an imported binding named like a
// storage global shadows the bare name (mirroring
// indexeddbguard's import handling), while qualified
// spellings and side-effect imports stay live.

func h29Verdicts(body string) map[string]int {
	got := Analyze([]models.Exchange{
		page("https://app.example.test/x", body),
	})
	out := map[string]int{}
	for _, e := range got {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestHardening20261229DefaultViewStorage(t *testing.T) {
	loud := []string{
		`<script>document.defaultView.localStorage.setItem("auth_token", v)</script>`,
		`<script>window.document.defaultView.localStorage.setItem("auth_token", v)</script>`,
		`<script>document.defaultView.localStorage.auth_token = v</script>`,
		`<script>const w = document.defaultView; w.localStorage.setItem("auth_token", v)</script>`,
		`<script>const {localStorage: ls} = document.defaultView; ls.setItem("auth_token", v)</script>`,
		`<script>const ls = document.defaultView.localStorage; ls.setItem("auth_token", v)</script>`,
	}
	for _, body := range loud {
		if got := h29Verdicts(body); got[VerdictLocalSensitiveKey] == 0 {
			t.Errorf("missed defaultView sensitive write %q: %v", body, got)
		}
	}
	// sessionStorage through defaultView stays quiet.
	got := h29Verdicts(`<script>document.defaultView.sessionStorage.setItem("auth_token", v)</script>`)
	if got[VerdictSessionSensitiveKey] == 0 || got[VerdictLocalSensitiveKey] != 0 {
		t.Errorf("defaultView session write: %v", got)
	}
	// A shadowed document is not the page document.
	for _, body := range []string{
		`<script>const document = {defaultView: {localStorage: {setItem(){}}}}; document.defaultView.localStorage.setItem("auth_token", v)</script>`,
		`<script>function f(document) { document.defaultView.localStorage.setItem("auth_token", v); }</script>`,
		`<script>foo.document.defaultView.localStorage.setItem("auth_token", v)</script>`,
	} {
		if got := h29Verdicts(body); len(got) != 0 {
			t.Errorf("false positive %q: %v", body, got)
		}
	}
}

func TestHardening20261229ImportShadow(t *testing.T) {
	inert := []string{
		`<script type="module">import localStorage from "x"; localStorage.setItem("auth_token", v)</script>`,
		`<script type="module">import {localStorage} from "x"; localStorage.setItem("auth_token", v)</script>`,
		`<script type="module">import {store as localStorage} from "x"; localStorage.setItem("auth_token", v)</script>`,
		`<script type="module">import * as window from "x"; window.localStorage.setItem("auth_token", v)</script>`,
		`<script type="module">import sessionStorage, {x} from "x"; sessionStorage.setItem("auth_token", v)</script>`,
	}
	for _, body := range inert {
		if got := h29Verdicts(body); len(got) != 0 {
			t.Errorf("imported binding flagged %q: %v", body, got)
		}
	}
	// Positive controls: a side-effect import, an import
	// under another name, and the qualified spelling past
	// a bare-name import all leave the real storage live.
	live := []string{
		`<script type="module">import "x"; localStorage.setItem("auth_token", v)</script>`,
		`<script type="module">import {localStorage as ls} from "x"; localStorage.setItem("auth_token", v)</script>`,
		`<script type="module">import localStorage from "x"; window.localStorage.setItem("auth_token", v)</script>`,
		`<script>localStorage.setItem("auth_token", v)</script>`,
	}
	for _, body := range live {
		if got := h29Verdicts(body); got[VerdictLocalSensitiveKey] == 0 {
			t.Errorf("missed live sensitive write %q: %v", body, got)
		}
	}
	// Benign key stays a quiet inventory entry, not loud.
	got := h29Verdicts(`<script>document.defaultView.localStorage.setItem("theme", v)</script>`)
	if got[VerdictStorageUse] == 0 || got[VerdictLocalSensitiveKey] != 0 {
		t.Errorf("benign defaultView write: %v", got)
	}
}
