package eventsourceguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29: the 2026-12-28 URL-constructor
// unwrapping was not applied everywhere a literal target
// can hide. Reflect.construct's argument array only read
// a bare literal, a nested new URL(...) as the URL input
// or as the base argument was not unwrapped, and a
// parenthesised constructor name new (URL)(...) was not
// recognised. All are ordinary browser shapes that open
// the same credentialed cross-origin stream.
func TestReview20261229URLConstructorBypasses(t *testing.T) {
	loud := []string{
		// Reflect.construct with a URL object target.
		`<script>Reflect.construct(EventSource, [new URL("https://api.other.example.test/s"), {withCredentials: true}])</script>`,
		// Nested URL object as the URL input.
		`<script>new EventSource(new URL(new URL("https://api.other.example.test/s")), {withCredentials: true})</script>`,
		// Nested URL object as the base argument.
		`<script>new EventSource(new URL("/s", new URL("https://api.other.example.test")), {withCredentials: true})</script>`,
		// Parenthesised constructor name.
		`<script>new EventSource(new (URL)("https://api.other.example.test/s"), {withCredentials: true})</script>`,
		`<script>new EventSource(new (window.URL)("https://api.other.example.test/s"), {withCredentials: true})</script>`,
	}
	for _, body := range loud {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/feed", body),
		})
		e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]
		if !ok || !e.Loud {
			t.Errorf("body %s entries = %+v, want loud credentialed cross-origin", body, entries)
		}
	}

	// Positive controls: same-origin spellings of the
	// same shapes stay quiet, a non-credentialed
	// cross-origin Reflect shape is not loud, and a
	// non-literal nested base is not inventoried.
	quiet := []string{
		`<script>Reflect.construct(EventSource, [new URL("https://app.example.test/s"), {withCredentials: true}])</script>`,
		`<script>new EventSource(new URL(new URL("https://app.example.test/s")), {withCredentials: true})</script>`,
		`<script>new EventSource(new URL("/s", new URL("https://app.example.test")), {withCredentials: true})</script>`,
		`<script>new EventSource(new (URL)("https://app.example.test/s"), {withCredentials: true})</script>`,
		`<script>Reflect.construct(EventSource, [new URL("https://api.other.example.test/s"), {withCredentials: false}])</script>`,
		`<script>new EventSource(new URL("/s", new URL(base)), {withCredentials: true})</script>`,
	}
	for _, body := range quiet {
		entries := Analyze([]models.Exchange{
			page("https://app.example.test/feed", body),
		})
		if e, ok := verdicts(entries)[VerdictCredentialedCrossOrigin]; ok && e.Loud {
			t.Errorf("control body %s entries = %+v, want no loud credentialed cross-origin", body, entries)
		}
	}
}
