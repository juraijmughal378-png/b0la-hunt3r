package documentdomain

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: script-data double escape — code after
// the inner close is still script a browser runs.
func TestReview20261229DoubleEscapedAssignment(t *testing.T) {
	const home = "https://app.example.test/home"
	entries := Analyze([]models.Exchange{page(home,
		`<script><!--
<script>
</script>
document.domain="example.test"</script>`)})
	if e, ok := verdicts(entries)[VerdictAssignment]; !ok || !e.Loud {
		t.Errorf("double-escaped assignment not judged: %+v", entries)
	}
	// Controls: without the <!-- escape the inner close
	// ends the script; ordinary assignment still loud,
	// a read stays quiet.
	entries = Analyze([]models.Exchange{page(home,
		`<script><script></script>document.domain="example.test"</script>`)})
	if _, ok := verdicts(entries)[VerdictAssignment]; ok {
		t.Errorf("code after real close judged: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(home,
		`<script>document.domain="example.test"</script>`)})
	if e, ok := verdicts(entries)[VerdictAssignment]; !ok || !e.Loud {
		t.Errorf("ordinary assignment: %+v", entries)
	}
	entries = Analyze([]models.Exchange{page(home,
		`<script>const d=document.domain</script>`)})
	if e, ok := verdicts(entries)[VerdictRead]; !ok || e.Loud {
		t.Errorf("read: %+v", entries)
	}
}
