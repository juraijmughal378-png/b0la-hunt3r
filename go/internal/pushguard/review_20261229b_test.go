package pushguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29b (second pass): alias chains,
// Reflect.get, named frames (frames.<name>) and computed
// members (parenthesised / array / key-alias spellings)
// reach the same API as the direct form, so they
// inventory alike. Lookalike receivers, a locally bound
// Reflect/frames, a reassigned alias or key, an unknown
// key and inert text stay quiet.
func TestReview20261229bAliasReflectNamedComputed(t *testing.T) {
	has := func(body string) bool {
		for _, e := range Analyze([]models.Exchange{{IdentityLabel: "alice",
			Method: "GET", Status: 200, URL: "https://app.example.test/x",
			ResponseBody: body}}) {
			if e.Verdict == VerdictSubscribe {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain pushManager": `<script>const pm=reg.pushManager;const q=pm;q.subscribe({})</script>`,
		"alias chain reg":         `<script>const r=reg;const s=r;s.pushManager.subscribe({})</script>`,
		"reflect get pushManager": `<script>Reflect.get(reg,'pushManager').subscribe({})</script>`,
		"reflect get subscribe":   `<script>Reflect.get(reg.pushManager,'subscribe').call(reg.pushManager,{})</script>`,
		"named frame":             `<script>(await frames.pushFrame.navigator.serviceWorker.ready).pushManager.subscribe({})</script>`,
		"computed paren concat":   `<script>reg[('push'+'Manager')].subscribe({})</script>`,
		"computed method":         `<script>reg.pushManager[(('subscribe'))]({})</script>`,
		"computed key alias":      `<script>const k='pushManager';const j=k;reg[j].subscribe({})</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"reflect wrong prop":     `<script>Reflect.get(reg,'other').subscribe({})</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(reg,'pushManager').subscribe({})</script>`,
		"reassigned alias chain": `<script>let pm=reg.pushManager;pm={subscribe(){}};const q=pm;q.subscribe({})</script>`,
		"key reassigned":         `<script>let k='pushManager';k='other';reg[k].subscribe({})</script>`,
		"inert string":           `<script>var s='reg.pushManager.subscribe'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
