package proofcontract

import (
	"encoding/json"
	"strings"
	"testing"
)

// Lane V second pass (2026-12-29): unicode identity
// (NFC vs NFD spellings of one name) and oversize /
// deeply-nested hand-edited pack artefacts.

func TestReview20261229bFoldIdentityNFCNFD(t *testing.T) {
	pairs := [][2]string{
		{"josé", "jose\u0301"}, // precomposed vs combining acute
		{"niño", "nin\u0303o"}, // tilde
		{"müller", "mu\u0308ller"},
		{"françois", "franc\u0327ois"}, // cedilla
		{"άlice", "α\u0301lice"},       // Greek tonos
		{"йuri", "и\u0306uri"},         // Cyrillic breve
		{"straße", "strasse"},
		{"æsa", "aesa"},
		{"œuvre", "oeuvre"},
	}
	for _, p := range pairs {
		if FoldIdentityLabel(p[0]) != FoldIdentityLabel(p[1]) {
			t.Errorf("FoldIdentityLabel(%q)=%q != FoldIdentityLabel(%q)=%q",
				p[0], FoldIdentityLabel(p[0]), p[1], FoldIdentityLabel(p[1]))
		}
	}
	if NormalizeRuleName("cánary_marker_match") != "canary_marker_match" ||
		NormalizeRuleName("ca\u0301nary_marker_match") != "canary_marker_match" {
		t.Errorf("rule NFC/NFD spellings do not bind: %q / %q",
			NormalizeRuleName("cánary_marker_match"), NormalizeRuleName("ca\u0301nary_marker_match"))
	}
	// Distinct names stay distinct.
	if FoldIdentityLabel("alice") == FoldIdentityLabel("bob") {
		t.Error("alice folds to bob")
	}
	// A pack whose owner/accessed-as are NFC/NFD spellings
	// of one identity is a self-replay, never valid.
	pack := validPack()
	pack.Identities.Owner = "josé"
	pack.Identities.AccessedAs = "jose\u0301"
	for i := range pack.Exchanges {
		if pack.Exchanges[i].Identity == "alice" {
			pack.Exchanges[i].Identity = "josé"
		} else {
			pack.Exchanges[i].Identity = "jose\u0301"
		}
	}
	if res := Validate(pack); res.Valid {
		t.Errorf("NFC/NFD self-replay pack valid: %+v", res)
	}
	// Positive control: genuinely distinct accented names.
	pack.Identities.AccessedAs = "maría"
	for i := range pack.Exchanges {
		if pack.Exchanges[i].Identity != "josé" {
			pack.Exchanges[i].Identity = "maría"
		}
	}
	if res := Validate(pack); !res.Valid {
		t.Errorf("distinct accented identities rejected: %v", res.Problems)
	}
}

func TestReview20261229bParseOversizeAndDepth(t *testing.T) {
	raw, err := json.Marshal(validPack())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Fatalf("clean pack refused: %v", err)
	}
	// Deeply nested JSON: the duplicate-key scan must
	// refuse by depth, not recurse unbounded.
	deep := `{"x":` + strings.Repeat("[", 5000) + strings.Repeat("]", 5000) + `}`
	if _, err := Parse([]byte(deep)); err == nil ||
		!strings.Contains(strings.ToLower(err.Error()), "deep") &&
			!strings.Contains(strings.ToLower(err.Error()), "nest") {
		t.Errorf("deep nesting error = %v, want a depth refusal", err)
	}
	// Oversize: a valid pack padded past the pack-file
	// cap with trailing whitespace is refused before
	// decoding, however valid the document inside is.
	big := append(append([]byte(nil), raw...), []byte(strings.Repeat(" ", 64<<20))...)
	if _, err := Parse(big); err == nil ||
		!strings.Contains(strings.ToLower(err.Error()), "cap") &&
			!strings.Contains(strings.ToLower(err.Error()), "exceed") &&
			!strings.Contains(strings.ToLower(err.Error()), "oversize") {
		t.Errorf("oversize pack error = %v, want a cap refusal", err)
	}
}
