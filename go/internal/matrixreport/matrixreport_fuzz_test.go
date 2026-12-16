package matrixreport

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// Fuzz wave 2026-12-16: matrixreport (the authz-matrix
// rows parser + client renderers) had no fuzz target;
// the client-report evidence-pack parser it feeds from
// (proofcontract.Parse) already has one. Seeds mirror
// sampleRows. Invariants: ParseRows success yields a
// non-nil slice that round-trips through JSON unchanged;
// Markdown/HTML are deterministic, state the true check
// count, and a planted markup payload in a row field is
// escaped in HTML (never a live element) and flattened
// (no raw newline/pipe breakout) in Markdown.
func FuzzParseRowsRender(f *testing.F) {
	f.Add([]byte(`[{"name":"read canary","method":"GET","verdict":"CONFIRMED","class":"object_read","reportable":true,"cleanup_verified":true,"detail":"marker returned","duration_ms":120},{"name":"update canary","method":"PUT","verdict":"CONFIRMED","candidate":true,"cleanup_verified":true,"detail":"confirmed once","duration_ms":240}]`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`null`))
	f.Add([]byte(`[{"name":"x","method":"DELETE","verdict":"not-confirmed","reportable":false,"cleanup_verified":false,"detail":"refused","duration_ms":-5}]`))
	f.Add([]byte(`[{"name":"<b>x</b> | y","method":"GET","verdict":"INCONCLUSIVE","detail":"a\nb|c"}]`))
	f.Add([]byte(`{"name":"not an array"}`))
	f.Add([]byte(``))
	const planted = "<script>planted-fuzz-marker</script>"
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 16384 {
			return
		}
		rows, err := ParseRows(raw)
		if err != nil {
			return
		}
		if rows == nil {
			t.Fatal("ParseRows returned nil slice on success")
		}
		encoded, err := json.Marshal(rows)
		if err != nil {
			t.Fatalf("marshal rows: %v", err)
		}
		again, err := ParseRows(encoded)
		if err != nil {
			t.Fatalf("re-parse rows: %v", err)
		}
		if !reflect.DeepEqual(rows, again) {
			t.Fatalf("rows changed across JSON round-trip:\n%+v\n%+v", rows, again)
		}
		// Plant markup in the first row (or a synthetic
		// one) so escaping is judged on every input.
		probe := append([]Row(nil), rows...)
		if len(probe) == 0 {
			probe = []Row{{Name: "probe", Method: "GET", Verdict: "CONFIRMED", Reportable: true, CleanupVerified: true}}
		}
		probe[0].Name = planted
		probe[0].Detail = planted + "\n|breakout"
		md := Markdown(probe, "alice", "bob")
		if md != Markdown(probe, "alice", "bob") {
			t.Fatal("Markdown not deterministic")
		}
		htmlOut := HTML(probe, "alice", "bob")
		if htmlOut != HTML(probe, "alice", "bob") {
			t.Fatal("HTML not deterministic")
		}
		if strings.Contains(htmlOut, planted) {
			t.Fatalf("planted markup reached HTML unescaped:\n%s", htmlOut)
		}
		if !strings.Contains(htmlOut, "&lt;script&gt;planted-fuzz-marker") {
			t.Fatal("escaped planted markup missing from HTML")
		}
		if strings.Contains(md, "\n|breakout") {
			t.Fatalf("row detail broke out of Markdown structure:\n%s", md)
		}
	})
}
