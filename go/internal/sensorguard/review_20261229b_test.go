package sensorguard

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
			if e.Verdict == VerdictAccelerometer {
				return true
			}
		}
		return false
	}
	for name, body := range map[string]string{
		"alias chain ctor":      `<script>const A=Accelerometer;const B=A;new B()</script>`,
		"reflect get ctor":      `<script>new (Reflect.get(window,'Accelerometer'))()</script>`,
		"reflect alias get":     `<script>const g=Reflect.get;const h=g;new (h(window,'Accelerometer'))()</script>`,
		"named frame":           `<script>new frames.sensorFrame.Accelerometer()</script>`,
		"named frame alias":     `<script>const f=frames.sensorFrame;new f.Accelerometer()</script>`,
		"computed paren concat": `<script>new window[('Accelero'+'meter')]()</script>`,
		"computed key alias":    `<script>const k='Accelerometer';const j=k;new window[j]()</script>`,
	} {
		if !has(body) {
			t.Errorf("%s form missed", name)
		}
	}
	for name, body := range map[string]string{
		"lookalike reflect":      `<script>new (Reflect.get(foo,'Accelerometer'))()</script>`,
		"shadowed reflect":       `<script>const Reflect={get:(o,k)=>o[k]};new (Reflect.get(window,'Accelerometer'))()</script>`,
		"shadowed frames":        `<script>const frames={sensorFrame:{Accelerometer:class{}}};new frames.sensorFrame.Accelerometer()</script>`,
		"member frames":          `<script>new foo.frames.sensorFrame.Accelerometer()</script>`,
		"reassigned alias chain": `<script>let A=Accelerometer;A=class{};const B=A;new B()</script>`,
		"key reassigned":         `<script>let k='Accelerometer';k='Other';new window[k]()</script>`,
		"inert string":           `<script>var s='new Accelerometer'</script>`,
	} {
		if has(body) {
			t.Errorf("%s control flagged", name)
		}
	}
}
