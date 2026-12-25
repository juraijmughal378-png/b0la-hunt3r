package globalid

import "testing"

// FuzzDecodeRoundTrip: anything Decode accepts must
// re-encode to itself in its own dialect (base64
// alphabet/padding, or gid service), and the scanning
// entry points must never panic.
func FuzzDecodeRoundTrip(f *testing.F) {
	f.Add("VXNlcjo0Mg==")
	f.Add("Tm90ZTo3")
	f.Add("gid://shopify/Product/123")
	f.Add("gid://gitlab/Ci::Pipeline/77")
	f.Add("not base64!!")
	f.Add("")
	f.Add(`{"query":"query { node(id: \"VXNlcjo0Mg==\") { id } }","variables":{}}`)
	f.Fuzz(func(t *testing.T, s string) {
		if g, ok := Decode(s); ok {
			v, ok := g.WithTypeLocal(g.Type, g.LocalID)
			if !ok || v != s {
				t.Fatalf("Decode(%q)=%+v re-encodes to %q/%v", s, g, v, ok)
			}
			for _, c := range GenerateSwaps(s, "99", []string{"Order", "Note"}) {
				if c.AutoConfirm {
					t.Fatalf("auto-confirmable candidate: %+v", c)
				}
				if _, ok := Decode(c.Value); !ok {
					t.Fatalf("candidate does not decode: %+v", c)
				}
			}
		}
		_ = ScanQuery(s)
		_ = ScanBody(s)
	})
}
