package proofcontract

import (
	"encoding/json"
	"strings"
	"testing"
)

// Lane AP second pass (2026-12-29): encoding edges
// beside the duplicate-key scan. Parse already refuses
// invalid UTF-8 bytes, but a hand-built pack could
// still Validate with invalid UTF-8 in a text field —
// json.Marshal then rewrites it to U+FFFD, so the pack
// on disk is not the pack that was validated. Duplicate
// keys spelled with escapes stay refused (control).
func TestLaneAP20261229bValidateInvalidUTF8Fields(t *testing.T) {
	if res := Validate(validPack()); !res.Valid {
		t.Fatalf("clean pack invalid: %v", res.Problems)
	}
	for name, mutate := range map[string]func(*Pack){
		"title":       func(p *Pack) { p.Finding.Title = "read \xff note" },
		"owner":       func(p *Pack) { p.Identities.Owner = "ali\xffce" },
		"remediation": func(p *Pack) { p.Remediation = "scope \xfe lookups" },
		"exchange url": func(p *Pack) {
			p.Exchanges[0].URL = "https://api.example.test/items/\xff"
		},
	} {
		pack := validPack()
		mutate(&pack)
		// Keep exchange identities consistent where the
		// mutation renamed an identity, so the encoding
		// problem is the one judged.
		if name == "owner" {
			pack.Exchanges[0].Identity = pack.Identities.Owner
		}
		res := Validate(pack)
		if res.Valid {
			t.Errorf("%s: invalid UTF-8 pack valid", name)
			continue
		}
		joined := strings.Join(res.Problems, "\n")
		if !strings.Contains(strings.ToLower(joined), "utf-8") {
			t.Errorf("%s: problems do not name UTF-8: %v", name, res.Problems)
		}
	}
	// Controls: a valid pack round-trips Parse, and a
	// duplicate key spelled with a unicode escape is
	// still a duplicate.
	raw, err := json.Marshal(validPack())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Errorf("clean pack Parse refused: %v", err)
	}
	dup := strings.Replace(string(raw),
		`"schema_version":1`,
		`"schema_version":1,"schema_versio\u006e":1`, 1)
	if dup == string(raw) {
		t.Fatal("duplicate-key fixture did not apply")
	}
	if _, err := Parse([]byte(dup)); err == nil {
		t.Error("escaped duplicate key accepted")
	}
}
