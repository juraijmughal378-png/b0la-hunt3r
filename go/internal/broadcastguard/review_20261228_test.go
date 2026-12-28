package broadcastguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28: a bound constructor still
// constructs — new (BroadcastChannel.bind(null))('x')
// and Reflect.construct(BroadcastChannel.bind(null),
// ['x']) both create a real BroadcastChannel (bound
// functions forward [[Construct]] to their target) —
// but every pattern required the name to be followed by
// a non-dot boundary, so the .bind spelling was missed.
func TestReview20261228BoundConstructor(t *testing.T) {
	for _, body := range []string{
		`<script>new (BroadcastChannel.bind(null))('x')</script>`,
		`<script>new (BroadcastChannel.bind(null, 'x'))()</script>`,
		`<script>new (window.BroadcastChannel.bind(null))('x')</script>`,
		`<script>Reflect.construct(BroadcastChannel.bind(null), ['x'])</script>`,
		`<script>Reflect.construct.call(null, BroadcastChannel.bind(null), ['x'])</script>`,
		`<script>Reflect.construct.apply(null, [BroadcastChannel.bind(null), ['x']])</script>`,
	} {
		got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)})
		if len(got) != 1 || got[0].Verdict != VerdictChannel || got[0].Hits != 1 {
			t.Errorf("bound constructor missed: %s -> %+v", body, got)
		}
	}
	// Inert spellings stay inert: the unparenthesised
	// new BroadcastChannel.bind(null)('x') tries to
	// construct Function.prototype.bind itself and
	// throws, and a plain bound call without new also
	// throws (WebIDL constructors require new).
	for _, body := range []string{
		`<script>new BroadcastChannel.bind(null)('x')</script>`,
		`<script>BroadcastChannel.bind(null)('x')</script>`,
		`<script>new (foo.BroadcastChannel.bind(null))('x')</script>`,
	} {
		if got := Analyze([]models.Exchange{ex("https://app.example.test/x", body)}); len(got) != 0 {
			t.Errorf("inert spelling counted: %s -> %+v", body, got)
		}
	}
	// Positive control: the plain spelling still counts once.
	got := Analyze([]models.Exchange{ex("https://app.example.test/x",
		`<script>new BroadcastChannel('x')</script>`)})
	if len(got) != 1 || got[0].Verdict != VerdictChannel || got[0].Hits != 1 {
		t.Fatalf("positive control: %+v", got)
	}
}
