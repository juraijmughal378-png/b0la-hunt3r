package readbody

import (
	"strings"
	"testing"
)

// Wave-7 review 2026-12-26: disguised spellings of a
// destructive key/action must refuse exactly as the
// plain spelling does; genuine filters stay safe.
func TestReviewDisguisedDestructiveSpellings(t *testing.T) {
	unsafe := []string{
		`{"dеlete":true}`,      // Cyrillic e
		`{"𝐝𝐞𝐥𝐞𝐭𝐞":1}`,         // math-bold
		"{\"dele\u0301te\":1}", // combining acute
		`{"ⓓelete":1}`,         // circled d
		`{"action":"dеlete"}`,  // Cyrillic in value
		`{"action":"𝐝𝐞𝐥𝐞𝐭𝐞"}`,
		`{"promote":true}`,
		`{"impersonate":"bob"}`,
		`{"action":"promote"}`,
		`{"action":"impersonate"}`,
		`{"q":"<#assign x=1>"}`, // Freemarker directive
		`{"q":"{!! $x !!}"}`,    // Blade raw echo
	}
	for _, body := range unsafe {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("QUERY body %s judged safe, want refused", body)
		}
	}
	safe := []string{
		`{"filter":{"status":"open","limit":10}}`,
		`{"action":"search","q":"delete policy notes"}`,
		`{"editor":"alice","address":"1 Main St"}`,
	}
	for _, body := range safe {
		if !IsSafeReadBody("QUERY", body) {
			t.Errorf("QUERY body %s judged unsafe, want safe", body)
		}
	}
}

// Deeply nested action carriers must refuse by depth,
// not by quadratic re-scan / stack growth.
func TestReviewDeepCarrierNestingRefused(t *testing.T) {
	body := strings.Repeat(`{"action":`, 2000) + `{"name":"search"}` +
		strings.Repeat(`}`, 2000)
	if IsSafeReadBody("QUERY", body) {
		t.Fatal("deeply nested carrier body judged safe")
	}
}
