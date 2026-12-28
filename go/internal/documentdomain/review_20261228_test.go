package documentdomain

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: Reflect.set / Object.defineProperty
// write document.domain without an assignment operator.
func TestReviewReflectAndDefinePropertyAssignment(t *testing.T) {
	for _, body := range []string{
		`<script>Reflect.set(document, "domain", "example.test")</script>`,
		`<script>Reflect.set(window.document, 'domain', suffix)</script>`,
		`<script>Object.defineProperty(document, "domain", {value: "example.test"})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
		e, ok := verdicts(entries)[VerdictAssignment]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: other properties and reads stay
	// quiet / unreported as assignments.
	for _, body := range []string{
		`<script>Reflect.set(document, "title", "x")</script>`,
		`<script>const d = Reflect.get(document, "domain")</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
		if _, ok := verdicts(entries)[VerdictAssignment]; ok {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
