package gqllab

// Adversarial review 2026-12-28 second pass: field
// merging at the root. The same field with the same
// arguments written twice under different
// @skip/@include directives is one merged field on a
// real server (each occurrence's directive decides
// whether its selection contributes); nested
// selections already merge this way here, but the
// root refused it as a duplicate response key — a
// valid client operation judged as a refusal.
// Failing-first, with positive controls that
// conflicting duplicates still refuse, a skipped
// occurrence's selection is never unioned in, and
// defended scoping still holds.

import (
	"strings"
	"testing"
)

func TestReview20261228bRootFieldMergingAcrossDirectives(t *testing.T) {
	srv, ts := labServer(t, Defended)
	// Plain occurrence plus a skipped occurrence: the
	// plain selection answers, the skipped selection
	// (body) must not be unioned in.
	body := labPost20261225(t, ts.URL,
		`query { a: document(id: "2") { owner } a: document(id: "2") @skip(if: true) { body } }`, nil)
	if strings.Contains(body, "duplicate") || !strings.Contains(body, `"owner":"bob"`) {
		t.Errorf("plain+skipped root merge refused or empty: %s", body)
	}
	if strings.Contains(body, srv.BobMarker) {
		t.Errorf("skipped occurrence selection unioned in: %s", body)
	}
	// Skipped occurrence first, plain second.
	body = labPost20261225(t, ts.URL,
		`query { a: document(id: "2") @skip(if: true) { owner } a: document(id: "2") { body } }`, nil)
	if strings.Contains(body, "duplicate") || !strings.Contains(body, srv.BobMarker) {
		t.Errorf("skipped+plain root merge refused or empty: %s", body)
	}
	if strings.Contains(body, `"owner"`) {
		t.Errorf("skipped first occurrence selection unioned in: %s", body)
	}
	// Variable-gated occurrence: included unions,
	// excluded does not.
	q := `query($show: Boolean!) { a: document(id: "2") { owner } a: document(id: "2") @include(if: $show) { body } }`
	body = labPost20261225(t, ts.URL, q, map[string]any{"show": true})
	if !strings.Contains(body, `"owner":"bob"`) || !strings.Contains(body, srv.BobMarker) {
		t.Errorf("included occurrence not unioned: %s", body)
	}
	body = labPost20261225(t, ts.URL, q, map[string]any{"show": false})
	if !strings.Contains(body, `"owner":"bob"`) || strings.Contains(body, srv.BobMarker) {
		t.Errorf("excluded occurrence unioned or plain lost: %s", body)
	}
	// Defended victim through merged occurrences: the
	// plain occurrence is refused per-field, never
	// leaked, and the operation is not refused whole.
	body = labPost20261225(t, ts.URL,
		`query { a: node(id: "`+GlobalID("1")+`") @skip(if: true) { owner } a: node(id: "`+GlobalID("1")+`") { body } }`, nil)
	if strings.Contains(body, srv.AliceMarker) || !strings.Contains(body, "FORBIDDEN") {
		t.Errorf("defended merged victim shape wrong: %s", body)
	}
	// Every occurrence skipped: the response key is
	// absent, neither defended nor leaking.
	body = labPost20261225(t, ts.URL,
		`query { a: document(id: "2") @skip(if: true) { owner } a: document(id: "2") @include(if: false) { body } }`, nil)
	if strings.Contains(body, `"a":`) || strings.Contains(body, srv.BobMarker) {
		t.Errorf("all-skipped merged field present: %s", body)
	}
	// Positive control: conflicting duplicates (same
	// key, different arguments) still refuse whole.
	body = labPost20261225(t, ts.URL,
		`query { x: node(id: "`+GlobalID("1")+`") { body } x: node(id: "`+GlobalID("2")+`") { body } }`, nil)
	if !strings.Contains(body, "duplicate response key") || strings.Contains(body, srv.AliceMarker) {
		t.Errorf("conflicting duplicate not refused: %s", body)
	}
}
