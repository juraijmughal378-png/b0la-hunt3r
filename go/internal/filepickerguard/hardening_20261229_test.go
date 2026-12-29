package filepickerguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The immediately-invoked .bind form and a bound alias run
// the picker exactly as the direct and .call/.apply forms
// do; the same holds for createWritable and
// getAsFileSystemHandle.
func TestBindForms20261229(t *testing.T) {
	cases := []struct {
		name, url, body, verdict string
		loud                     bool
	}{
		{"save bind invoked", "https://app.example.test/x",
			`<script>showSaveFilePicker.bind(window)()</script>`, VerdictSavePicker, false},
		{"qualified directory bind invoked", "https://app.example.test/x",
			`<script>window.showDirectoryPicker.bind(window)()</script>`, VerdictDirectoryPicker, false},
		{"bound alias called", "https://app.example.test/x",
			`<script>const save = window.showSaveFilePicker.bind(window); save();</script>`, VerdictSavePicker, false},
		{"bare bound alias called", "https://app.example.test/x",
			`<script>const open = showOpenFilePicker.bind(window); open();</script>`, VerdictOpenPicker, false},
		{"alias bind invoked at use", "https://app.example.test/x",
			`<script>const save = window.showSaveFilePicker; save.bind(window)();</script>`, VerdictSavePicker, false},
		{"createWritable bind invoked", "https://app.example.test/x",
			`<script>handle.createWritable.bind(handle)()</script>`, VerdictCreateWritable, false},
		{"fs handle bind invoked", "https://app.example.test/x",
			`<script>item.getAsFileSystemHandle.bind(item)()</script>`, VerdictFileSystemHandle, false},
		{"self-name bound alias called", "https://app.example.test/x",
			`<script>const showSaveFilePicker = window.showSaveFilePicker.bind(window); showSaveFilePicker();</script>`, VerdictSavePicker, false},
		{"insecure bind invoked", "http://app.example.test/x",
			`<script>showSaveFilePicker.bind(window)()</script>`, VerdictInsecureContext, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Analyze([]models.Exchange{ex(c.url, c.body)})
			found := false
			for _, e := range got {
				if e.Verdict == c.verdict {
					found = true
					if e.Loud != c.loud {
						t.Errorf("loud=%v want %v", e.Loud, c.loud)
					}
				}
			}
			if !found {
				t.Errorf("verdict %s not in %+v", c.verdict, got)
			}
		})
	}
}

// Positive controls: a bind that is never invoked is a bare
// reference, a member lookalike stays inert, and the direct
// known-bad shape is still inventoried.
func TestBindFormControls20261229(t *testing.T) {
	for _, body := range []string{
		`<script>const save = window.showSaveFilePicker.bind(window);</script>`,
		`<script>showSaveFilePicker.bind(window);</script>`,
		`<script>foo.showSaveFilePicker.bind(foo)()</script>`,
		`<script>const save = window.showSaveFilePicker.bind(window); other();</script>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("body %q: got %+v, want none", body, got)
		}
	}
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		`<script>showSaveFilePicker()</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictSavePicker {
		t.Errorf("direct known-bad: got %+v", got)
	}
}
