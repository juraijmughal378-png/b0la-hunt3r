package readbody

import "testing"

// Lane S 2026-12-29: acronym-camel spellings. keyWords
// splits lower->upper humps (deleteUser) but an
// all-caps run followed by a Pascal tail stays one
// word (DELETEUser, HTTPDelete), so a destructive verb
// spelled that way rode a QUERY read leg as an ordinary
// filter key / action value.
func TestLaneS20261229AcronymCamelDestructiveRefused(t *testing.T) {
	for _, body := range []string{
		`{"DELETEUser":1}`,
		`{"HTTPDelete":1}`,
		`{"filter":{"DELETEUser":1}}`,
		`{"action":"DELETEUser"}`,
		`{"action":"HTTPDelete"}`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = true, want refused", body)
		}
	}
}

// Positive controls: ordinary acronym-camel filter keys
// and benign action values stay approved, and the
// already-caught spellings stay refused.
func TestLaneS20261229AcronymCamelControls(t *testing.T) {
	for _, body := range []string{
		`{"HTTPSConnection":1}`,
		`{"URLValue":"x"}`,
		`{"action":"search"}`,
		`{"action":"GETUser"}`,
		`{"query":"query { me }"}`,
	} {
		if !IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = false, want approved", body)
		}
	}
	for _, body := range []string{
		`{"deleteUser":1}`,
		`{"DeleteUser":1}`,
		`{"action":"delete"}`,
	} {
		if IsSafeReadBody("QUERY", body) {
			t.Errorf("IsSafeReadBody(QUERY, %s) = true, want refused", body)
		}
	}
}
