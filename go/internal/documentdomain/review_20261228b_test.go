package documentdomain

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b: Object.assign(document, {domain: v})
// writes document.domain with neither an assignment
// operator nor a Reflect/defineProperty call.
func TestReviewObjectAssignDomain(t *testing.T) {
	for _, body := range []string{
		`<script>Object.assign(document, {domain: "example.test"})</script>`,
		`<script>Object.assign(window.document, {"domain": suffix})</script>`,
		`<script>Object.assign(document, {title: "x", domain})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
		e, ok := verdicts(entries)[VerdictAssignment]
		if !ok || !e.Loud {
			t.Fatalf("body %s entries = %+v", body, entries)
		}
	}
	// Positive controls: other properties, a lookalike
	// target, and a nested domain key are not assignments
	// of document.domain.
	for _, body := range []string{
		`<script>Object.assign(document, {title: "x"})</script>`,
		`<script>Object.assign(config, {domain: "example.test"})</script>`,
		`<script>Object.assign(document, {dataset: {domain: "x"}})</script>`,
		`<script>foo.Object.assign(document, {domain: "example.test"})</script>`,
	} {
		entries := Analyze([]models.Exchange{page("https://app.example.test/a", body)})
		if _, ok := verdicts(entries)[VerdictAssignment]; ok {
			t.Fatalf("control body %s entries = %+v", body, entries)
		}
	}
}
