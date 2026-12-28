package filepickerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: Function.prototype.call/apply spellings.
// showSaveFilePicker and friends are ordinary function objects
// (WebIDL operations), so showSaveFilePicker.call(window) and
// window.showOpenFilePicker.apply(window, []) really invoke the
// picker, and handle.createWritable.call(handle) really opens
// the writable. The call regexes required "(" directly after
// the API name, so every .call/.apply spelling evaded the
// inventory (gamepadguard already accepts .call/.apply).

func review20261228Verdicts(body, url string) map[string]int {
	out := map[string]int{}
	for _, e := range Analyze([]models.Exchange{ex(url, body)}) {
		out[e.Verdict] += e.Hits
	}
	return out
}

func TestReview20261228CallApplySpellings(t *testing.T) {
	const https = "https://app.example.test/x"
	cases := []struct{ body, verdict string }{
		{`<script>showSaveFilePicker.call(window)</script>`, VerdictSavePicker},
		{`<script>window.showOpenFilePicker.apply(window, [])</script>`, VerdictOpenPicker},
		{`<script>showDirectoryPicker?.call(window)</script>`, VerdictDirectoryPicker},
		{`<script>handle.createWritable.call(handle)</script>`, VerdictCreateWritable},
		{`<script>item.getAsFileSystemHandle.apply(item, [x])</script>`, VerdictFileSystemHandle},
		{`<script>const save = window.showSaveFilePicker; save.call(window)</script>`, VerdictSavePicker},
	}
	for _, c := range cases {
		if got := review20261228Verdicts(c.body, https); got[c.verdict] != 1 {
			t.Errorf("call/apply spelling %q: want %s x1, got %v", c.body, c.verdict, got)
		}
	}
	// The loud shape must survive the spelling too.
	if got := review20261228Verdicts(
		`<script>showSaveFilePicker.call(window)</script>`,
		"http://app.example.test/x"); got[VerdictInsecureContext] != 1 {
		t.Errorf("insecure call spelling: got %v", got)
	}
	// Positive control: the plain call still inventories.
	if got := review20261228Verdicts(
		`<script>showSaveFilePicker()</script>`, https); got[VerdictSavePicker] != 1 {
		t.Errorf("positive control plain call: got %v", got)
	}
	// Inert controls: .caller is not a call of the picker, a
	// member lookalike stays foreign, and a shadowed local
	// invoked via .call is still the local, not the global.
	for _, body := range []string{
		`<script>showSaveFilePicker.caller()</script>`,
		`<script>foo.showSaveFilePicker.call(window)</script>`,
		`<script>const showSaveFilePicker = fake; showSaveFilePicker.call(window)</script>`,
		`<script>const save = window.showSaveFilePicker; save.caller()</script>`,
	} {
		if got := review20261228Verdicts(body, https); len(got) != 0 {
			t.Errorf("inert control %q flagged: %v", body, got)
		}
	}
}
