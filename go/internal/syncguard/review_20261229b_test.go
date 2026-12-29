package syncguard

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
			if e.Verdict == VerdictRegister || e.Verdict == VerdictManager {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain sync":      `<script>const s=reg.sync;const t=s;t.register('x')</script>`,
		"alias chain reg":       `<script>const r=reg;const q=r;q.sync.register('x')</script>`,
		"reflect get sync":      `<script>Reflect.get(reg,'sync').register('x')</script>`,
		"reflect get register":  `<script>Reflect.get(reg.sync,'register').call(reg.sync,'x')</script>`,
		"named frame manager":   `<script>if(frames.syncFrame.SyncManager){}</script>`,
		"named frame alias":     `<script>const f=frames.syncFrame;if(f.SyncManager){}</script>`,
		"computed paren concat": `<script>reg[('sy'+'nc')].register('x')</script>`,
		"computed key alias":    `<script>const k='sync';const j=k;reg[j].register('x')</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"reflect wrong prop":     `<script>Reflect.get(reg,'other').register('x')</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};Reflect.get(reg,'sync').register('x')</script>`,
		"shadowed frames":        `<script>const frames={syncFrame:{SyncManager:class{}}};if(frames.syncFrame.SyncManager){}</script>`,
		"member frames":          `<script>if(foo.frames.syncFrame.SyncManager){}</script>`,
		"reassigned alias chain": `<script>let s=reg.sync;s={register(){}};const t=s;t.register('x')</script>`,
		"key reassigned":         `<script>let k='sync';k='other';reg[k].register('x')</script>`,
		"inert string":           `<script>var s='reg.sync.register'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
