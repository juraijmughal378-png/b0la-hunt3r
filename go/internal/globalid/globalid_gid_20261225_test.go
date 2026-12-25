package globalid

// Lane F 2026-12-25: the gid://service/Type/local dialect
// (Shopify/GitLab/Rails) was invisible — Decode rejected
// it, ScanBody/CollectFromVariables harvested nothing from
// a badly named variable, GenerateSwaps returned nil.
// These tests pin recognition AND the non-equivalence
// rules: gid vs base64 vs raw, and service vs service,
// are different keys; ambiguity never folds.

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestGIDDecode20261225(t *testing.T) {
	g, ok := Decode("gid://shopify/Product/123456")
	if !ok || g.Format != FormatGID || g.Service != "shopify" ||
		g.Type != "Product" || g.LocalID != "123456" ||
		g.Kind != LocalNumeric || g.Alphabet != "" || g.Padded {
		t.Fatalf("Decode gid = %+v, %v", g, ok)
	}
	// Namespaced model names (Rails/GitLab shape).
	g, ok = Decode("gid://gitlab/Ci::Pipeline/77")
	if !ok || g.Type != "Ci::Pipeline" || g.LocalID != "77" {
		t.Fatalf("Decode namespaced gid = %+v, %v", g, ok)
	}
	// UUID local keeps its kind (Key case-folds it).
	uuid := "550E8400-E29B-41D4-A716-446655440000"
	g, ok = Decode("gid://lab/Document/" + uuid)
	if !ok || g.Kind != LocalUUID {
		t.Fatalf("Decode gid uuid = %+v, %v", g, ok)
	}
	other, _ := Decode("gid://lab/Document/" + strings.ToLower(uuid))
	if g.Key() != other.Key() {
		t.Errorf("gid UUID case must fold in Key: %q vs %q", g.Key(), other.Key())
	}
}

func TestGIDRejects20261225(t *testing.T) {
	for _, bad := range []string{
		"gid://shopify/Product/",          // empty local
		"gid://shopify/Product",           // missing segment
		"gid://shopify/Product/123/extra", // extra segment
		"gid://shopify/Product/123/",      // trailing slash
		"gid://shopify/Product/123?x=1",   // query
		"gid://shopify/Product/123#frag",  // fragment
		"gid://shopify/Product/%31%32",    // percent-encoded local
		"gid://Shopify/Product/123",       // service case not folded
		"GID://shopify/Product/123",       // scheme case not folded
		"gid:///Product/123",              // empty service
		"gid://shopify//123",              // empty type
		"gid://shopify/123/456",           // type must name a type
		"gid://shopify/Product/..",        // separator-only local
		"gid://shopify/Product/.",         // separator-only local
		"sgid://shopify/Product/123--sig", // signed: never recognised
		"gid://shopify/Product/12 3",      // whitespace
		"gid://-shopify/Product/123",      // service must start a letter
		"gid://shopify-/Product/123",      // trailing separator
		"gid://shop..ify/Product/123",     // doubled separator
		"gid://shopify/Admin::/123",       // empty namespace segment
		"gid://shopify/::User/123",        // empty namespace segment
	} {
		if g, ok := Decode(bad); ok {
			t.Errorf("Decode(%q) = %+v, want reject", bad, g)
		}
	}
}

func TestGlobalIDKeysNeverEquateDialects20261225(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("Document:1"))
	keys := map[string]string{}
	for name, value := range map[string]string{
		"base64 padded":   b64,
		"base64 unpadded": base64.RawStdEncoding.EncodeToString([]byte("Document:1")),
		"gid lab":         "gid://lab/Document/1",
		"gid other":       "gid://other/Document/1",
		"base64 User":     base64.StdEncoding.EncodeToString([]byte("User:1")),
		"gid User":        "gid://lab/User/1",
		"leading zero":    base64.StdEncoding.EncodeToString([]byte("Document:01")),
		"gid leading 0":   "gid://lab/Document/01",
	} {
		g, ok := Decode(value)
		if !ok {
			t.Fatalf("Decode(%q) rejected", value)
		}
		keys[name] = g.Key()
	}
	// The one fold: respellings of one encoded pair.
	if keys["base64 padded"] != keys["base64 unpadded"] {
		t.Errorf("padded/unpadded must share a key")
	}
	seen := map[string]string{"base64 padded": keys["base64 padded"]}
	for name, key := range keys {
		if name == "base64 padded" || name == "base64 unpadded" {
			continue
		}
		if prev, dup := seen[key]; dup {
			t.Errorf("%s key equals %s key %q: dialects/types/services must not equate",
				name, prev, key)
		}
		seen[key] = name
	}
	// Raw and plain-pair forms are not global IDs at all.
	for _, raw := range []string{"1", "Document:1"} {
		if _, ok := Decode(raw); ok {
			t.Errorf("Decode(%q) accepted, want reject", raw)
		}
	}
}

func TestGIDReencodePreservesDialect20261225(t *testing.T) {
	g, _ := Decode("gid://shopify/Product/123")
	if v, ok := g.WithLocal("456"); !ok || v != "gid://shopify/Product/456" {
		t.Errorf("WithLocal = %q, %v", v, ok)
	}
	if v, ok := g.WithType("Order"); !ok || v != "gid://shopify/Order/123" {
		t.Errorf("WithType = %q, %v", v, ok)
	}
	if v, ok := EncodeGID("shopify", "Admin::User", "7"); !ok ||
		v != "gid://shopify/Admin::User/7" {
		t.Errorf("EncodeGID = %q, %v", v, ok)
	}
	for _, bad := range [][3]string{
		{"Shopify", "Product", "1"}, {"shopify", "123", "1"},
		{"shopify", "Product", ""}, {"shopify", "Product", "a/b"},
	} {
		if v, ok := EncodeGID(bad[0], bad[1], bad[2]); ok {
			t.Errorf("EncodeGID%v = %q, want reject", bad, v)
		}
	}
	// Round trip: anything EncodeGID mints, Decode reads
	// back with the same key.
	v, _ := EncodeGID("gitlab", "Ci::Pipeline", "77")
	back, ok := Decode(v)
	if !ok || back.Type != "Ci::Pipeline" || back.Service != "gitlab" {
		t.Errorf("round trip %q -> %+v, %v", v, back, ok)
	}
}

func TestGIDScanAndCollect20261225(t *testing.T) {
	// node(id:) literal gid is a global reference now.
	refs := ScanQuery(`query { node(id: "gid://shopify/Product/123") { id } }`)
	if len(refs) != 1 || !refs[0].IsGlobal || !refs[0].IsNodeField ||
		refs[0].Global.Type != "Product" || refs[0].Global.Service != "shopify" {
		t.Fatalf("ScanQuery gid = %+v", refs)
	}
	// Badly named variable: the audit-gap shape.
	refs = ScanBody(`{"query":"query($c: ID) { search(cursor: $c) { id } }",` +
		`"variables":{"c":"gid://shopify/Product/123"}}`)
	found := false
	for _, r := range refs {
		if r.IsGlobal && r.Global.LocalID == "123" {
			found = true
		}
	}
	if !found {
		t.Fatalf("ScanBody gid cursor = %+v, want global ref", refs)
	}
	refs = CollectFromVariables(map[string]any{
		"ref": "gid://shopify/Product/123",
		"ids": []any{"gid://shopify/Product/124", "gid://other/Product/123"},
	})
	if len(refs) != 3 {
		t.Fatalf("CollectFromVariables gid = %+v, want 3", refs)
	}
	for _, r := range refs {
		if !r.IsGlobal {
			t.Errorf("ref not global: %+v", r)
		}
	}
}

func TestGIDGenerateSwaps20261225(t *testing.T) {
	// Raw victim local: same-type gid swap, service kept.
	cands := GenerateSwaps("gid://shopify/Product/123", "456", nil)
	if len(cands) != 1 || cands[0].Kind != SwapSameType ||
		cands[0].Value != "gid://shopify/Product/456" ||
		cands[0].TypeConfusion || cands[0].AutoConfirm {
		t.Fatalf("gid same-type swap = %+v", cands)
	}
	// Same object: no candidate.
	if cands := GenerateSwaps("gid://shopify/Product/123",
		"gid://shopify/Product/123", nil); len(cands) != 0 {
		t.Errorf("same gid object produced %+v", cands)
	}
	// Same type/local in another dialect or service is NOT
	// the same object: a flagged cross-dialect candidate,
	// rendered in the observed dialect.
	b64 := base64.StdEncoding.EncodeToString([]byte("Product:123"))
	for _, victim := range []string{b64, "gid://other/Product/123"} {
		cands := GenerateSwaps("gid://shopify/Product/123", victim, nil)
		if len(cands) != 1 || !cands[0].TypeConfusion ||
			cands[0].Kind != SwapTypeConfusion ||
			cands[0].Value != "gid://shopify/Product/123" ||
			cands[0].AutoConfirm {
			t.Errorf("cross-dialect victim %q = %+v, want flagged candidate", victim, cands)
		}
	}
	// Victim gid, observed base64: flagged, rendered base64.
	cands = GenerateSwaps(b64, "gid://shopify/Product/456", nil)
	want := base64.StdEncoding.EncodeToString([]byte("Product:456"))
	if len(cands) != 1 || !cands[0].TypeConfusion || cands[0].Value != want {
		t.Errorf("gid victim into base64 = %+v, want flagged %q", cands, want)
	}
	// Type-confusion variants keep the gid service.
	cands = GenerateSwaps("gid://shopify/Product/123", "", []string{"Order", "Product"})
	if len(cands) != 1 || cands[0].Value != "gid://shopify/Order/123" ||
		!cands[0].TypeConfusion {
		t.Errorf("gid confusion variants = %+v", cands)
	}
}
