package domsink

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 second pass: noscript content is raw text
// with scripting on, and "in select"/"in frameset"
// ignore handler/anchor tokens — none of it runs. A
// script in select/frameset is still processed.
func TestReview20261229bNoscriptSelectFramesetInert(t *testing.T) {
	for _, body := range []string{
		`<noscript><div onclick="el.innerHTML=location.hash"></noscript>`,
		`<noscript><a href="javascript:alert(1)">x</a></noscript>`,
		`<noscript><script>el.innerHTML=location.hash</script></noscript>`,
		`<select><div onclick="el.innerHTML=location.hash"></select>`,
		`<select><a href="javascript:alert(1)">x</a></select>`,
		`<frameset><div onclick="el.innerHTML=location.hash"></frameset>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		for _, e := range entries {
			if e.Loud {
				t.Errorf("inert %q loud: %+v", body, entries)
			}
		}
	}
	for _, body := range []string{
		`<select><script>el.innerHTML=location.hash</script></select>`,
		`<frameset><script>el.innerHTML=location.hash</script></frameset>`,
		`<noscript><p>x</noscript><div onclick="el.innerHTML=location.hash">`,
		`<script>el.innerHTML=location.hash</script>`,
	} {
		entries := Analyze([]models.Exchange{page(body)})
		if e, ok := verdicts(entries)[VerdictSourceAndSink]; !ok || !e.Loud {
			t.Errorf("live sink %q: %+v", body, entries)
		}
	}
}
