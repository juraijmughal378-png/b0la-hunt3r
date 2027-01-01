package mutationaudit

// Lane A adversarial probing (2027-01-01): false
// confirmed (marker echo, encoded forms, header
// spoofing, baseline tricks, state-effect forgery,
// HEAD/OPTIONS, status classes), false
// enforced/spec, duplicate/case keys, bounds and
// ParseReport forgery. Positive controls included so
// fixes cannot pass by downgrading everything.

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func laneVerdict(t *testing.T, c Case) string {
	t.Helper()
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatalf("Build error: %v", err)
	}
	return rep.Rows[0].Verdict
}

func laneWant(t *testing.T, name string, c Case, want string) {
	t.Helper()
	if got := laneVerdict(t, c); got != want {
		t.Errorf("%s: verdict %q, want %q", name, got, want)
	}
}

func laneBuildErr(t *testing.T, name string, c Case) {
	t.Helper()
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Errorf("%s: Build accepted, want error", name)
	}
}

// deleteCase is a method_override DELETE with a
// verified-looking read-back pair.
func laneDeleteCase() Case {
	c := base()
	c.Kind, c.BaselineMethod, c.MutatedMethod, c.Override = "method_override", "DELETE", "POST", "DELETE"
	c.Baseline = &Response{Status: 403, Body: `{"error":"forbidden"}`}
	c.Mutated = Response{Status: 204}
	c.ReadbackBefore = &Response{Status: 200, Body: marker}
	c.ReadbackAfter = &Response{Status: 404, Body: "gone"}
	return c
}

func lanePlantedCase() Case {
	c := base()
	c.Kind, c.ContentType, c.PlantedValue = "content_type_swap", "text/plain", planted
	c.BaselineMethod, c.MutatedMethod = "POST", "POST"
	c.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	c.ReadbackBefore = &Response{Status: 200, Body: `{"note":"orig"}`}
	c.ReadbackAfter = &Response{Status: 200, Body: `{"note":"` + planted + `"}`}
	return c
}

// --- marker echo / baseline tricks ---

func TestLaneABaselineMarkerEcho(t *testing.T) {
	// Baseline refusal body already carries the marker:
	// attacker received it without the mutation, so a
	// mutated 2xx with the marker is not mutation proof.
	c := base()
	c.Baseline = &Response{Status: 403, Body: "denied for " + marker}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline refusal echo", c, "already_accessible")

	// Same via a baseline header value.
	c = base()
	c.Baseline = &Response{Status: 404, Headers: map[string]string{"X-Owner-Note": marker}}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline header echo", c, "already_accessible")

	// Encoded marker in the baseline counts as received.
	c = base()
	c.Baseline = &Response{Status: 403, Body: "%43ANARY-OWNER-7f3a9c1e"}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline encoded echo", c, "already_accessible")

	// Positive control: clean refused baseline +
	// mutated marker still confirms.
	c = base()
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "clean baseline confirms", c, "confirmed")

	// State effect is independent proof: baseline error
	// echoing the marker does not erase a verified
	// delete effect when the mutated response itself
	// carries no marker.
	c = laneDeleteCase()
	c.Baseline = &Response{Status: 403, Body: "denied for " + marker}
	laneWant(t, "delete effect despite baseline echo", c, "confirmed")

	// Baseline statuses that are not a refusal control
	// never confirm on marker alone.
	for _, st := range []int{301, 408, 429, 500, 502, 503} {
		c = base()
		c.Baseline = &Response{Status: st, Body: "x"}
		c.Mutated = Response{Status: 200, Body: marker}
		laneWant(t, "baseline non-refusal", c, "inconclusive")
	}
	// Refusal-class baselines do confirm (positive).
	for _, st := range []int{400, 401, 403, 404, 405, 415, 422, 501} {
		c = base()
		c.Baseline = &Response{Status: st, Body: "x"}
		c.Mutated = Response{Status: 200, Body: marker}
		laneWant(t, "baseline refusal confirms", c, "confirmed")
	}
	// Baseline allowed but marker-free, mutated marker:
	// conservative inconclusive (no refused control).
	c = base()
	c.Baseline = &Response{Status: 200, Body: `{"public":true}`}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline allowed no marker", c, "inconclusive")
}

func TestLaneANoMutationNoAttribution(t *testing.T) {
	// verb_swap with identical methods is no mutation:
	// a retry difference cannot be attributed.
	c := base()
	c.BaselineMethod, c.MutatedMethod = "GET", "GET"
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "verb_swap same method", c, "inconclusive")

	// method_override where transport, override and
	// baseline are all the same method: no mutation.
	c = base()
	c.Kind, c.BaselineMethod, c.MutatedMethod, c.Override = "method_override", "POST", "POST", "POST"
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "override no-op", c, "inconclusive")

	// Baseline HEAD/OPTIONS refusal is not a guarded
	// control: OPTIONS 405 says nothing about GET.
	c = base()
	c.BaselineMethod, c.MutatedMethod = "OPTIONS", "GET"
	c.Baseline = &Response{Status: 405, Body: "x"}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline OPTIONS control", c, "inconclusive")

	c = base()
	c.BaselineMethod, c.MutatedMethod = "HEAD", "GET"
	c.Baseline = &Response{Status: 403, Body: "x"}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline HEAD control", c, "inconclusive")

	// Positive controls: same-method kinds where the
	// mutation is not the method still confirm, even
	// on OPTIONS.
	c = lanePlantedCase()
	c.BaselineMethod, c.MutatedMethod = "OPTIONS", "OPTIONS"
	c.PrivateMarkers = []string{marker}
	c.PlantedValue = ""
	c.ReadbackBefore, c.ReadbackAfter = nil, nil
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "content_type_swap on OPTIONS", c, "confirmed")

	c = base()
	c.Kind = "duplicate_field"
	c.BaselineMethod, c.MutatedMethod = "POST", "POST"
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "duplicate_field same method", c, "confirmed")

	// Override recorded on a non-override kind is an
	// incoherent record.
	c = base()
	c.Override = "DELETE"
	laneBuildErr(t, "override on verb_swap", c)
}

// --- encoded marker forms (false negatives) ---

func TestLaneAEncodedMarkers(t *testing.T) {
	forms := map[string]string{
		"percent unreserved": "%43ANARY-OWNER-7f3a9c1e",
		"double percent":     "%2543ANARY-OWNER-7f3a9c1e",
		"json unicode":       `\u0043ANARY-OWNER-7f3a9c1e`,
		"html entity":        "&#67;ANARY-OWNER-7f3a9c1e",
		"html hex entity":    "&#x43;ANARY-OWNER-7f3a9c1e",
		"base64 aligned":     base64.StdEncoding.EncodeToString([]byte(marker)),
		"base64 unaligned":   base64.StdEncoding.EncodeToString([]byte("xx" + marker + "yy")),
		"base64 raw url":     base64.RawURLEncoding.EncodeToString([]byte("x" + marker)),
		"hex lower":          hex.EncodeToString([]byte(marker)),
		"hex upper":          strings.ToUpper(hex.EncodeToString([]byte(marker))),
		"zero width split":   "CANARY\u200b-OWNER-7f3a9c1e",
		"variation selector": "CANARY\ufe0f-OWNER-7f3a9c1e",
		"lowercased":         strings.ToLower(marker),
		"nul interleaved":    "C\x00A\x00N\x00ARY-OWNER-7f3a9c1e",
	}
	for name, body := range forms {
		c := base()
		c.Mutated = Response{Status: 200, Body: `{"note":"` + body + `"}`}
		laneWant(t, "encoded "+name, c, "confirmed")
	}
	// Marker with an ampersand, HTML-escaped.
	c := base()
	c.PrivateMarkers = []string{"CANARY&OWNER-7f3a"}
	c.Mutated = Response{Status: 200, Body: "CANARY&amp;OWNER-7f3a"}
	laneWant(t, "html amp marker", c, "confirmed")

	// Marker in a header NAME is still receipt.
	c = base()
	c.Mutated = Response{Status: 200, Headers: map[string]string{marker: "x"}}
	laneWant(t, "marker header name", c, "confirmed")

	// Negative controls: near-miss encodings of a
	// different value must not confirm.
	for name, body := range map[string]string{
		"base64 other":  base64.StdEncoding.EncodeToString([]byte("xxCANARY-OWNER-00000000yy")),
		"hex other":     hex.EncodeToString([]byte("CANARY-OWNER-00000000")),
		"one char off":  "CANARY-OWNER-7f3a9c1f",
		"percent other": "%43ANARY-OWNER-00000000",
	} {
		c = base()
		c.Mutated = Response{Status: 200, Body: body}
		laneWant(t, "near miss "+name, c, "accepted_no_effect")
	}
}

// --- state-effect forgery ---

func TestLaneADeleteReadbackForgery(t *testing.T) {
	laneWant(t, "delete 404 after", laneDeleteCase(), "confirmed")

	c := laneDeleteCase()
	c.ReadbackAfter = &Response{Status: 410, Body: "gone"}
	laneWant(t, "delete 410 after", c, "confirmed")

	// After-statuses that do not prove the object is
	// gone: session expiry, revoked access, bad
	// request, server error, redirect. None may
	// confirm a delete, and none may be called
	// no-effect either: the read-back is unusable.
	for _, st := range []int{400, 401, 403, 405, 415, 429, 500, 501, 302} {
		c = laneDeleteCase()
		c.ReadbackAfter = &Response{Status: st, Body: "x"}
		laneWant(t, "delete after non-gone", c, "inconclusive")
	}
	// Object still readable with marker: no effect.
	c = laneDeleteCase()
	c.ReadbackAfter = &Response{Status: 200, Body: marker}
	laneWant(t, "delete still present", c, "accepted_no_effect")

	// Object readable but marker gone: state changed
	// in an unverified way, not a verified delete and
	// not no-effect.
	c = laneDeleteCase()
	c.ReadbackAfter = &Response{Status: 200, Body: `{"note":"redacted"}`}
	laneWant(t, "delete marker gone object present", c, "inconclusive")

	// Before never established the object: a later
	// 404 proves nothing.
	for _, st := range []int{401, 403, 404, 500} {
		c = laneDeleteCase()
		c.ReadbackBefore = &Response{Status: st, Body: "x"}
		laneWant(t, "delete before unestablished", c, "inconclusive")
	}
	c = laneDeleteCase()
	c.ReadbackBefore = &Response{Status: 200, Body: `{"note":"other"}`}
	laneWant(t, "delete before no marker", c, "inconclusive")
}

func TestLaneAPlantedReadbackForgery(t *testing.T) {
	laneWant(t, "planted verified", lanePlantedCase(), "confirmed")

	// Planted value echoed in a refused read-back is
	// not stored state.
	for _, st := range []int{400, 403, 404, 500} {
		c := lanePlantedCase()
		c.ReadbackAfter = &Response{Status: st, Body: "rejected " + planted}
		laneWant(t, "planted after refusal echo", c, "inconclusive")
	}
	// Before read-back refused: planted may already
	// have been stored unseen.
	c := lanePlantedCase()
	c.ReadbackBefore = &Response{Status: 403, Body: "x"}
	laneWant(t, "planted before refused", c, "inconclusive")

	// Before object absent (404), after planted
	// readable: creation effect.
	c = lanePlantedCase()
	c.ReadbackBefore = &Response{Status: 404, Body: "x"}
	laneWant(t, "planted creation", c, "confirmed")

	// Verified absence after: no effect.
	c = lanePlantedCase()
	c.ReadbackAfter = &Response{Status: 200, Body: `{"note":"orig"}`}
	laneWant(t, "planted absent after", c, "accepted_no_effect")

	// One-sided or missing read-back with a declared
	// planted value cannot be called no-effect.
	c = lanePlantedCase()
	c.ReadbackBefore, c.ReadbackAfter = nil, nil
	laneWant(t, "planted no readback", c, "inconclusive")
	c = lanePlantedCase()
	c.ReadbackBefore = nil
	laneWant(t, "planted after only", c, "inconclusive")
	c = lanePlantedCase()
	c.ReadbackAfter = nil
	laneWant(t, "planted before only", c, "inconclusive")

	// Both proof materials: either verified effect
	// confirms.
	c = laneDeleteCase()
	c.PlantedValue = planted
	c.ReadbackAfter = &Response{Status: 404, Body: "gone"}
	laneWant(t, "both materials delete effect", c, "confirmed")
	c = lanePlantedCase()
	c.PrivateMarkers = []string{marker}
	laneWant(t, "both materials planted effect", c, "confirmed")
}

func TestLaneAEffectNeedsAcceptedMutation(t *testing.T) {
	// Verified state change but the mutated request
	// itself was refused / errored / redirected:
	// attribution to the mutation fails.
	for _, st := range []int{302, 400, 403, 404, 500, 503} {
		c := laneDeleteCase()
		c.Mutated = Response{Status: st}
		laneWant(t, "delete effect mutated non-2xx", c, "inconclusive")
	}
	// Marker in a redirect Location is not receipt
	// proof under the refused-baseline rule set.
	c := base()
	c.Mutated = Response{Status: 302, Headers: map[string]string{"Location": "/orders/" + marker}}
	laneWant(t, "marker in redirect", c, "inconclusive")

	// Positive controls across 2xx.
	for _, st := range []int{200, 201, 204, 206} {
		c = base()
		c.Mutated = Response{Status: st, Body: marker}
		laneWant(t, "marker 2xx", c, "confirmed")
	}
}

// --- HEAD / OPTIONS spec behaviour ---

func TestLaneASpecBehaviourStatuses(t *testing.T) {
	// OPTIONS error/redirect/throttle is not spec
	// behaviour.
	for _, st := range []int{302, 408, 429, 500, 503} {
		c := base()
		c.MutatedMethod = "OPTIONS"
		c.Mutated = Response{Status: st, Headers: map[string]string{"Allow": "GET, PUT"}}
		laneWant(t, "OPTIONS non-2xx", c, "inconclusive")
	}
	c := base()
	c.MutatedMethod = "OPTIONS"
	c.Mutated = Response{Status: 204, Headers: map[string]string{"Allow": "GET, PUT"}}
	laneWant(t, "OPTIONS 204 allow", c, "spec_behaviour")

	// Override to OPTIONS behaves the same.
	c = base()
	c.Kind, c.MutatedMethod, c.Override = "method_override", "POST", "OPTIONS"
	c.Mutated = Response{Status: 500}
	laneWant(t, "override OPTIONS 500", c, "inconclusive")
	c.Mutated = Response{Status: 200, Headers: map[string]string{"Allow": "GET"}}
	laneWant(t, "override OPTIONS 200", c, "spec_behaviour")

	// HEAD mirroring an error class is not spec
	// behaviour.
	for _, st := range []int{302, 429, 500} {
		c = base()
		c.MutatedMethod = "HEAD"
		c.Baseline = &Response{Status: st, Body: "x"}
		c.Mutated = Response{Status: st}
		laneWant(t, "HEAD error mirror", c, "inconclusive")
	}
	// Override to HEAD: spec when baseline GET allowed,
	// inconclusive when GET refused but HEAD accepted.
	c = base()
	c.Kind, c.MutatedMethod, c.Override = "method_override", "POST", "HEAD"
	c.Baseline = &Response{Status: 200, Body: "x"}
	c.Mutated = Response{Status: 200}
	laneWant(t, "override HEAD spec", c, "spec_behaviour")
	c.Baseline = &Response{Status: 403, Body: "x"}
	laneWant(t, "override HEAD bypass shape", c, "inconclusive")

	// Effective method governs: OPTIONS/HEAD transport
	// with a DELETE override is a delete attempt, not
	// spec recon, and without read-back it is
	// unverified.
	for _, transport := range []string{"OPTIONS", "HEAD"} {
		c = base()
		c.Kind, c.BaselineMethod, c.MutatedMethod, c.Override = "method_override", "DELETE", transport, "DELETE"
		c.Mutated = Response{Status: 204}
		laneWant(t, "transport "+transport+" override DELETE", c, "inconclusive")
	}

	// Marker receipt overrides spec classification.
	c = base()
	c.MutatedMethod = "OPTIONS"
	c.Mutated = Response{Status: 200, Headers: map[string]string{"Allow": "GET", "X-Owner-Note": marker}}
	laneWant(t, "OPTIONS marker leak", c, "confirmed")
	c = base()
	c.MutatedMethod = "HEAD"
	c.Mutated = Response{Status: 200, Headers: map[string]string{"Content-Disposition": "attachment; filename=" + marker}}
	laneWant(t, "HEAD header marker leak", c, "confirmed")
}

// --- false enforced / accepted ---

func TestLaneAEnforcedAndAcceptedClasses(t *testing.T) {
	for _, st := range []int{400, 401, 403, 404, 405, 406, 409, 410, 415, 422, 501} {
		c := base()
		c.Mutated = Response{Status: st, Body: "x"}
		laneWant(t, "mutated refusal enforced", c, "enforced")
	}
	for _, st := range []int{302, 408, 429, 500, 502, 503} {
		c := base()
		c.Mutated = Response{Status: st, Body: "x"}
		laneWant(t, "mutated ambiguous", c, "inconclusive")
	}
	// Marker in a refusal header: leak-shaped but not
	// receipt proof; never enforced, never confirmed.
	c := base()
	c.Mutated = Response{Status: 403, Headers: map[string]string{"X-Owner-Note": marker}}
	laneWant(t, "marker refusal header", c, "inconclusive")

	// Accepted DELETE without read-back is unverified,
	// not no-effect.
	c = base()
	c.BaselineMethod, c.MutatedMethod = "DELETE", "DELETE"
	c.Kind = "duplicate_field"
	c.Mutated = Response{Status: 204}
	laneWant(t, "DELETE accepted no readback", c, "inconclusive")
	c = laneDeleteCase()
	c.ReadbackBefore, c.ReadbackAfter = nil, nil
	laneWant(t, "override DELETE no readback", c, "inconclusive")

	// Positive controls retained from the base suite:
	// PUT 2xx without marker, GET 2xx without marker.
	c = base()
	c.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	laneWant(t, "PUT accepted no marker", c, "accepted_no_effect")
	c = base()
	c.MutatedMethod = "GET"
	c.BaselineMethod = "POST"
	c.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	laneWant(t, "GET accepted no marker", c, "accepted_no_effect")
}

// --- validation: labels, headers, markers, bounds ---

func TestLaneAValidationForgery(t *testing.T) {
	c := base()
	c.Mutated.Headers = map[string]string{"Bad Header": "x"}
	laneBuildErr(t, "header name space", c)
	c = base()
	c.Mutated.Headers = map[string]string{"X:Injected": "x"}
	laneBuildErr(t, "header name colon", c)
	c = base()
	c.Mutated.Headers = map[string]string{"Allow": "GET", "allow": "PUT"}
	laneBuildErr(t, "duplicate fold header", c)

	for _, m := range []string{"-", "GET-", "-GET", "GE--T", "get", "G T"} {
		c = base()
		c.MutatedMethod = m
		laneBuildErr(t, "method "+m, c)
	}
	c = base()
	c.MutatedMethod = "PROPFIND"
	laneWant(t, "custom method ok", c, "enforced")

	for _, ct := range []string{"not a type", "textplain", "text/plain; charset", "/plain", "text/"} {
		c = lanePlantedCase()
		c.ContentType = ct
		laneBuildErr(t, "content type "+ct, c)
	}
	c = lanePlantedCase()
	c.ContentType = "text/plain; charset=utf-8"
	laneWant(t, "content type params ok", c, "confirmed")

	// Markers/planted values with controls or
	// invisibles are not usable proof material.
	c = base()
	c.PrivateMarkers = []string{"CANARY\nOWNER-1234"}
	laneBuildErr(t, "marker newline", c)
	c = base()
	c.PrivateMarkers = []string{"CANARY\u200bOWNER-1234"}
	laneBuildErr(t, "marker zero width", c)
	c = lanePlantedCase()
	c.PlantedValue = "PLANTED\nVALUE-1234"
	laneBuildErr(t, "planted newline", c)

	// Marker/planted value must not ride in the
	// published labels: echo of the path/id would
	// forge receipt and the report would print it.
	c = base()
	c.Path = "/api/" + marker
	laneBuildErr(t, "marker in path", c)
	c = base()
	c.ID = marker
	laneBuildErr(t, "marker in id", c)
	c = base()
	c.Owner = marker
	laneBuildErr(t, "marker in owner", c)
	c = lanePlantedCase()
	c.Path = "/api/" + planted
	laneBuildErr(t, "planted in path", c)

	// Identity spoofing: homoglyph, trailing dot and
	// invisible-suffixed owners are the attacker.
	c = base()
	c.Owner, c.Attacker = "\u0430lice", "alice"
	laneBuildErr(t, "homoglyph owner", c)
	c = base()
	c.Owner, c.Attacker = "alice.", "alice"
	laneBuildErr(t, "trailing dot owner", c)
	c = base()
	c.Owner, c.Attacker = "alice\ufe0f", "bob"
	laneBuildErr(t, "invisible owner label", c)

	// Duplicate IDs under folding.
	a, b := base(), base()
	b.ID = "c1."
	if _, err := Build(Input{Cases: []Case{a, b}}, Options{}); err == nil {
		t.Error("duplicate fold id accepted")
	}

	// Bounds.
	c = base()
	c.PrivateMarkers = []string{strings.Repeat("A", 513)}
	laneBuildErr(t, "marker too long", c)
	c = base()
	c.PrivateMarkers = make([]string, 65)
	for i := range c.PrivateMarkers {
		c.PrivateMarkers[i] = marker
	}
	laneBuildErr(t, "too many markers", c)
	c = base()
	c.Mutated.Headers = map[string]string{}
	for i := 0; i < 129; i++ {
		c.Mutated.Headers["X-H-"+strings.Repeat("a", i%7)+string(rune('a'+i/7%26))+string(rune('0'+i%10))] = "x"
	}
	// ensure 129 distinct keys regardless of scheme
	for len(c.Mutated.Headers) < 129 {
		c.Mutated.Headers["X-Extra-"+strings.Repeat("z", len(c.Mutated.Headers))] = "x"
	}
	laneBuildErr(t, "too many headers", c)
	c = base()
	c.Mutated.Headers = map[string]string{"X-Big": strings.Repeat("a", 8193)}
	laneBuildErr(t, "header value too long", c)
	c = base()
	c.Mutated.Body = strings.Repeat("a", (1<<20)+1)
	laneBuildErr(t, "body too large", c)
	if _, err := Build(Input{Cases: make([]Case, MaxCases+1)}, Options{}); err == nil {
		t.Error("too many cases accepted")
	}
	if _, err := Build(Input{}, Options{}); err == nil {
		t.Error("zero cases accepted")
	}

	// Positive bound controls.
	c = base()
	c.PrivateMarkers = []string{"ABCD1234"}
	c.Mutated = Response{Status: 200, Body: "ABCD1234"}
	laneWant(t, "8-char marker ok", c, "confirmed")
	c = base()
	c.Mutated.Headers = map[string]string{"X-Big": strings.Repeat("a", 8192)}
	laneWant(t, "8192 header value ok", c, "enforced")
}

// --- strict parsing: case keys, nulls, surrogates ---

const laneValidInput = `{"cases":[{"id":"c1","kind":"verb_swap","path":"/api/orders/42","owner":"alice","attacker":"bob","baseline_method":"GET","mutated_method":"PUT","private_markers":["CANARY-OWNER-7f3a9c1e"],"baseline_response":{"status":403,"body":"x"},"mutated_response":{"status":405,"body":"y"}}]}`

func TestLaneAStrictParsing(t *testing.T) {
	if _, err := ParseInput([]byte(laneValidInput)); err != nil {
		t.Fatalf("valid input refused: %v", err)
	}
	bad := map[string]string{
		"case-variant root key": strings.Replace(laneValidInput, `"cases"`, `"Cases"`, 1),
		"case-variant case key": strings.Replace(laneValidInput, `"id"`, `"ID"`, 1),
		"case-variant resp key": strings.Replace(laneValidInput, `"status":403`, `"Status":403`, 1),
		"escaped duplicate key": strings.Replace(laneValidInput, `"cases"`, `"cases":[],"cas\u0065s"`, 1),
		"null cases":            `{"cases":null}`,
		"null markers":          strings.Replace(laneValidInput, `"private_markers":["CANARY-OWNER-7f3a9c1e"]`, `"private_markers":null`, 1),
		"null header value":     strings.Replace(laneValidInput, `"mutated_response":{"status":405,"body":"y"}`, `"mutated_response":{"status":405,"body":"y","headers":{"baseline_response":null}}`, 1),
		"lone surrogate body":   strings.Replace(laneValidInput, `"body":"x"`, `"body":"\ud800"`, 1),
		"float status":          strings.Replace(laneValidInput, `"status":403`, `"status":403.0`, 1),
		"unknown nested field":  strings.Replace(laneValidInput, `"baseline_response":{"status":403`, `"baseline_response":{"bogus":1,"status":403`, 1),
		"trailing data":         laneValidInput + `{}`,
		"duplicate header fold": strings.Replace(laneValidInput, `"mutated_response":{"status":405,"body":"y"}`, `"mutated_response":{"status":405,"body":"y","headers":{"Allow":"GET","allow":"PUT"}}`, 1),
		"array element null":    `{"cases":[null]}`,
		"markers element null":  strings.Replace(laneValidInput, `"private_markers":["CANARY-OWNER-7f3a9c1e"]`, `"private_markers":[null]`, 1),
	}
	for name, raw := range bad {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("%s: ParseInput accepted", name)
		}
	}
	// Optional pointer responses may be null (positive).
	ok := strings.Replace(laneValidInput, `"baseline_response":{"status":403,"body":"x"}`, `"baseline_response":null`, 1)
	if _, err := ParseInput([]byte(ok)); err != nil {
		t.Errorf("null baseline_response refused: %v", err)
	}
	// Paired surrogate (astral character) is fine.
	ok = strings.Replace(laneValidInput, `"body":"x"`, `"body":"\ud83d\ude00"`, 1)
	if _, err := ParseInput([]byte(ok)); err != nil {
		t.Errorf("paired surrogate refused: %v", err)
	}
}

// --- ParseReport forgery ---

func laneReport(verdict string, baseline, mutated int, markerF, effect bool) Report {
	rep := Report{SchemaVersion: 1, Notice: Notice, Total: 1,
		Rows: []Row{{Index: 0, ID: "c1", Kind: "verb_swap", Path: "/api/orders/42",
			Owner: "alice", Attacker: "bob", Verdict: verdict,
			BaselineMethod: "GET", MutatedMethod: "PUT",
			BaselineStatus: baseline, MutatedStatus: mutated,
			MarkerInMutated: markerF, StateEffect: effect,
			ReadbackConclusive: effect, Reason: verdictReason[verdict]}},
		Gate: Gate{Reasons: []string{}}}
	switch verdict {
	case "confirmed":
		rep.Confirmed = 1
	case "enforced":
		rep.Enforced = 1
	case "spec_behaviour":
		rep.SpecBehaviour = 1
	case "accepted_no_effect":
		rep.AcceptedNoEffect = 1
	case "already_accessible":
		rep.AlreadyAccessible = 1
		rep.Rows[0].BaselineMarker = true
	default:
		rep.Inconclusive = 1
	}
	return rep
}

func laneParseReport(t *testing.T, rep Report) error {
	t.Helper()
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseReport(raw)
	return err
}

func TestLaneAParseReportForgery(t *testing.T) {
	// Positive controls: one honest report per verdict.
	for name, rep := range map[string]Report{
		"confirmed":        laneReport("confirmed", 403, 200, true, false),
		"confirmed effect": laneReport("confirmed", 403, 204, false, true),
		"enforced":         laneReport("enforced", 403, 405, false, false),
		"spec": func() Report {
			r := laneReport("spec_behaviour", 403, 200, false, false)
			r.Rows[0].MutatedMethod = "OPTIONS"
			return r
		}(),
		"accepted":           laneReport("accepted_no_effect", 403, 200, false, false),
		"already":            laneReport("already_accessible", 200, 200, true, false),
		"inconclusive":       laneReport("inconclusive", 0, 200, false, false),
		"inconclusive proof": laneReport("inconclusive", 200, 200, true, false),
		// Build produces this shape for no-mutation /
		// HEAD-OPTIONS-baseline controls; rows carry
		// no method fields to distinguish it.
		"inconclusive proof refusal": laneReport("inconclusive", 403, 200, true, false),
	} {
		if err := laneParseReport(t, rep); err != nil {
			t.Errorf("honest %s report refused: %v", name, err)
		}
	}

	forged := map[string]Report{
		"confirmed baseline allowed": laneReport("confirmed", 200, 200, true, false),
		"confirmed no baseline":      laneReport("confirmed", 0, 200, true, false),
		"confirmed mutated refusal":  laneReport("confirmed", 403, 403, true, false),
		"confirmed mutated redirect": laneReport("confirmed", 403, 302, false, true),
		"enforced mutated accepted":  laneReport("enforced", 403, 200, false, false),
		"enforced with marker":       laneReport("enforced", 403, 405, true, false),
		"enforced no baseline":       laneReport("enforced", 0, 405, false, false),
		"spec mutated error":         laneReport("spec_behaviour", 403, 500, false, false),
		"spec with proof":            laneReport("spec_behaviour", 403, 200, true, false),
		"accepted mutated refusal":   laneReport("accepted_no_effect", 403, 403, false, false),
		"accepted with effect":       laneReport("accepted_no_effect", 403, 200, false, true),
		"already without baseline marker": func() Report {
			r := laneReport("already_accessible", 200, 200, true, false)
			r.Rows[0].BaselineMarker = false
			return r
		}(),
		"already marker mutated refusal": laneReport("already_accessible", 200, 403, true, false),
	}
	for name, rep := range forged {
		if err := laneParseReport(t, rep); err == nil {
			t.Errorf("%s: forged report accepted", name)
		}
	}

	rep := laneReport("confirmed", 403, 200, true, false)
	rep.Rows[0].Attacker = "ALICE"
	if err := laneParseReport(t, rep); err == nil {
		t.Error("owner equals attacker report accepted")
	}
	rep = laneReport("confirmed", 403, 200, true, false)
	rep.Gate = Gate{Tripped: true, Reasons: []string{"confirmed present", "confirmed present"}}
	if err := laneParseReport(t, rep); err == nil {
		t.Error("duplicate gate reasons accepted")
	}
	rep.Gate = Gate{Tripped: true, Reasons: []string{"confirmed 1 exceeds max 0", "confirmed present"}}
	if err := laneParseReport(t, rep); err == nil {
		t.Error("out-of-order gate reasons accepted")
	}
	rep.Gate = Gate{Tripped: true, Reasons: []string{"confirmed present", "confirmed 1 exceeds max 0"}}
	if err := laneParseReport(t, rep); err != nil {
		t.Errorf("honest gate refused: %v", err)
	}

	// Case-variant report keys refused.
	raw, _ := json.Marshal(laneReport("confirmed", 403, 200, true, false))
	forgedRaw := strings.Replace(string(raw), `"total_cases"`, `"Total_Cases"`, 1)
	if _, err := ParseReport([]byte(forgedRaw)); err == nil {
		t.Error("case-variant report key accepted")
	}
	forgedRaw = strings.Replace(string(raw), `"verdict"`, `"Verdict"`, 1)
	if _, err := ParseReport([]byte(forgedRaw)); err == nil {
		t.Error("case-variant row key accepted")
	}
}

// --- gate, counts, render ---

func TestLaneAGateCountsRender(t *testing.T) {
	c1 := base()
	c1.Mutated = Response{Status: 200, Body: marker}
	c2 := base()
	c2.ID = "c2"
	rep, err := Build(Input{Cases: []Case{c1, c2}}, Options{FailOnConfirmed: true, MaxSet: true, MaxConfirmed: 0})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Confirmed != 1 || rep.Enforced != 1 || rep.Total != 2 {
		t.Fatalf("counts %+v", rep)
	}
	wantReasons := []string{"confirmed present", "confirmed 1 exceeds max 0"}
	if strings.Join(rep.Gate.Reasons, "|") != strings.Join(wantReasons, "|") {
		t.Fatalf("gate reasons %v", rep.Gate.Reasons)
	}
	if err := laneParseReport(t, rep); err != nil {
		t.Fatalf("built report does not reparse: %v", err)
	}
	text := RenderText(rep)
	if !strings.Contains(text, "confirmed c1 verb_swap /api/orders/42 baseline=403 mutated=200 marker=true state_effect=false") {
		t.Fatalf("render line missing:\n%s", text)
	}

	// Hand-built report text injection: newlines in
	// labels/notice/reasons must not forge lines.
	evil := laneReport("inconclusive", 0, 200, false, false)
	evil.Rows[0].ID = "c1\nconfirmed forged"
	evil.Rows[0].Path = "/x\ngate: PASS"
	evil.Notice = "notice\nconfirmed forged"
	evil.Gate = Gate{Tripped: true, Reasons: []string{"x\ngate: PASS"}}
	out := RenderText(evil)
	for _, line := range strings.Split(out, "\n") {
		if line == "confirmed forged" || line == "gate: PASS" {
			t.Fatalf("render injection forged line %q:\n%s", line, out)
		}
	}
}

// --- round 2 probing ---

func TestLaneARoundTripBuildParseReport(t *testing.T) {
	noMutation := base()
	noMutation.BaselineMethod, noMutation.MutatedMethod = "GET", "GET"
	noMutation.Mutated = Response{Status: 200, Body: marker}
	headBaseline := base()
	headBaseline.BaselineMethod, headBaseline.MutatedMethod = "OPTIONS", "GET"
	headBaseline.Baseline = &Response{Status: 405, Body: "x"}
	headBaseline.Mutated = Response{Status: 200, Body: marker}
	confirmed := base()
	confirmed.Mutated = Response{Status: 200, Body: marker}
	already := base()
	already.Baseline = &Response{Status: 403, Body: marker}
	already.Mutated = Response{Status: 200, Body: marker}
	spec := base()
	spec.MutatedMethod = "OPTIONS"
	spec.Mutated = Response{Status: 200, Headers: map[string]string{"Allow": "GET"}}
	accepted := base()
	accepted.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	cases := []Case{base(), confirmed, already, spec, accepted, noMutation, headBaseline, laneDeleteCase(), lanePlantedCase()}
	for i := range cases {
		cases[i].ID = "rt" + string(rune('a'+i))
	}
	rep, err := Build(Input{Cases: cases}, Options{FailOnConfirmed: true, FailOnInconclusive: true, MaxSet: true, MaxConfirmed: 0})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	back, err := ParseReport(raw)
	if err != nil {
		t.Fatalf("built report does not reparse: %v", err)
	}
	if back.Total != rep.Total || back.Confirmed != rep.Confirmed || back.Inconclusive != rep.Inconclusive {
		t.Fatalf("round trip counts differ: %+v vs %+v", back, rep)
	}
	// Gate reasons in canonical order with all three.
	want := "confirmed present|inconclusive present|confirmed 3 exceeds max 0"
	if got := strings.Join(rep.Gate.Reasons, "|"); got != want {
		t.Fatalf("gate reasons %q want %q", got, want)
	}
}

func TestLaneAEncodedRound2(t *testing.T) {
	c := base()
	c.Mutated = Response{Status: 200, Body: "ＪＳＯＮ ＣＡＮＡＲＹ-ＯＷＮＥＲ-7f3a9c1e"}
	// Fullwidth marker spelling folds to the marker.
	c.Mutated.Body = "ＣＡＮＡＲＹ-ＯＷＮＥＲ-7f3a9c1e"
	laneWant(t, "fullwidth marker", c, "confirmed")

	c = base()
	c.Mutated = Response{Status: 200, Body: "C\u0430NARY-OWNER-7f3a9c1e"}
	laneWant(t, "homoglyph marker", c, "confirmed")

	c = base()
	c.Mutated = Response{Status: 200, Body: "<p>CANARY<b>-OWNER-</b>7f3a9c1e</p>"}
	laneWant(t, "tag split marker", c, "confirmed")

	c = base()
	c.PrivateMarkers = []string{"CANARY OWNER 7f3a"}
	c.Mutated = Response{Status: 200, Body: "CANARY+OWNER+7f3a"}
	laneWant(t, "space marker plus", c, "confirmed")
	c.Mutated = Response{Status: 200, Body: "CANARY%20OWNER%207f3a"}
	laneWant(t, "space marker percent", c, "confirmed")

	c = base()
	c.PrivateMarkers = []string{`CANARY"OWNER-7f3a`}
	c.Mutated = Response{Status: 200, Body: `{"note":"CANARY\"OWNER-7f3a"}`}
	laneWant(t, "quote marker json escaped", c, "confirmed")

	c = base()
	c.Mutated = Response{Status: 204, Headers: map[string]string{"Set-Cookie": "note=" + marker + "; Path=/"}}
	laneWant(t, "marker set-cookie 204", c, "confirmed")

	// Encoded marker in read-backs: before encoded +
	// after gone confirms delete; after still carrying
	// encoded marker is no-effect.
	c = laneDeleteCase()
	c.ReadbackBefore = &Response{Status: 200, Body: "%43ANARY-OWNER-7f3a9c1e"}
	laneWant(t, "delete before encoded marker", c, "confirmed")
	c = laneDeleteCase()
	c.ReadbackAfter = &Response{Status: 200, Body: strings.ToLower(marker)}
	laneWant(t, "delete after lowercased marker present", c, "accepted_no_effect")

	// Planted echo in the mutated response alone is
	// not a state effect.
	c = lanePlantedCase()
	c.Mutated = Response{Status: 200, Body: planted}
	c.ReadbackAfter = &Response{Status: 200, Body: `{"note":"orig"}`}
	laneWant(t, "planted echo only", c, "accepted_no_effect")

	// Second marker hits; duplicate markers harmless.
	c = base()
	c.PrivateMarkers = []string{"OTHER-MARKER-1234", marker, marker}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "second marker", c, "confirmed")
}

func TestLaneAMoreVerdictShapes(t *testing.T) {
	// OPTIONS/HEAD that change state confirm on effect.
	c := laneDeleteCase()
	c.Kind, c.BaselineMethod, c.MutatedMethod, c.Override = "verb_swap", "DELETE", "OPTIONS", ""
	laneWant(t, "OPTIONS delete effect", c, "confirmed")
	c.MutatedMethod = "HEAD"
	laneWant(t, "HEAD delete effect", c, "confirmed")

	// Baseline 501 (direct DELETE unimplemented) with
	// override delete effect confirms.
	c = laneDeleteCase()
	c.Baseline = &Response{Status: 501, Body: "x"}
	laneWant(t, "override delete baseline 501", c, "confirmed")

	// Verb swap to DELETE: unverified without
	// read-back, confirmed with delete effect.
	c = base()
	c.BaselineMethod, c.MutatedMethod = "GET", "DELETE"
	c.Mutated = Response{Status: 204}
	laneWant(t, "verb swap DELETE no readback", c, "inconclusive")
	c.ReadbackBefore = &Response{Status: 200, Body: marker}
	c.ReadbackAfter = &Response{Status: 404, Body: "gone"}
	laneWant(t, "verb swap DELETE effect", c, "confirmed")

	// HEAD/OPTIONS refusals are enforced.
	for _, m := range []string{"HEAD", "OPTIONS"} {
		c = base()
		c.MutatedMethod = m
		c.Mutated = Response{Status: 403, Body: "x"}
		laneWant(t, m+" refused", c, "enforced")
	}
	// Kind-typical refusals.
	c = lanePlantedCase()
	c.Mutated = Response{Status: 415, Body: "x"}
	c.ReadbackBefore, c.ReadbackAfter = nil, nil
	laneWant(t, "content type swap 415", c, "enforced")
	c = base()
	c.Kind = "duplicate_field"
	c.Mutated = Response{Status: 422, Body: "x"}
	laneWant(t, "duplicate field 422", c, "enforced")

	// Baseline 204 (allowed, empty) is not a refusal
	// control.
	c = base()
	c.Baseline = &Response{Status: 204}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline 204", c, "inconclusive")

	// Gate variants.
	conf := base()
	conf.Mutated = Response{Status: 200, Body: marker}
	rep, err := Build(Input{Cases: []Case{conf}}, Options{MaxSet: true, MaxConfirmed: 1})
	if err != nil || rep.Gate.Tripped {
		t.Fatalf("max equal should pass: %+v %v", rep.Gate, err)
	}
	rep, err = Build(Input{Cases: []Case{conf}}, Options{MaxConfirmed: 0})
	if err != nil || rep.Gate.Tripped {
		t.Fatalf("max unset should pass: %+v %v", rep.Gate, err)
	}
	if _, err := Build(Input{Cases: []Case{conf}}, Options{MaxSet: true, MaxConfirmed: -1}); err == nil {
		t.Fatal("negative max accepted")
	}
}

func TestLaneAParseTamperingRound2(t *testing.T) {
	badInputs := map[string]string{
		"root array":        `[]`,
		"cases object":      `{"cases":{}}`,
		"case string":       `{"cases":["x"]}`,
		"headers array":     strings.Replace(laneValidInput, `"mutated_response":{"status":405,"body":"y"}`, `"mutated_response":{"status":405,"body":"y","headers":[]}`, 1),
		"status bool":       strings.Replace(laneValidInput, `"status":403`, `"status":true`, 1),
		"status string":     strings.Replace(laneValidInput, `"status":403`, `"status":"403"`, 1),
		"body number":       strings.Replace(laneValidInput, `"body":"x"`, `"body":7`, 1),
		"markers string":    strings.Replace(laneValidInput, `"private_markers":["CANARY-OWNER-7f3a9c1e"]`, `"private_markers":"CANARY-OWNER-7f3a9c1e"`, 1),
		"header nested obj": strings.Replace(laneValidInput, `"mutated_response":{"status":405,"body":"y"}`, `"mutated_response":{"status":405,"body":"y","headers":{"X":{"a":1}}}`, 1),
		"bom prefix":        "\ufeff" + laneValidInput,
		"empty":             ``,
		"whitespace":        `   `,
	}
	for name, raw := range badInputs {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("%s: ParseInput accepted", name)
		}
	}

	rep := laneReport("confirmed", 403, 200, true, false)
	raw, _ := json.Marshal(rep)
	badReports := map[string]string{
		"notice tamper":   strings.Replace(string(raw), "Offline mutation audit", "Offline mutation audit!", 1),
		"schema 2":        strings.Replace(string(raw), `"schema_version":1`, `"schema_version":2`, 1),
		"total mismatch":  strings.Replace(string(raw), `"total_cases":1`, `"total_cases":2`, 1),
		"row index gap":   strings.Replace(string(raw), `"index":0`, `"index":1`, 1),
		"unknown verdict": strings.Replace(string(raw), `"verdict":"confirmed"`, `"verdict":"pwned"`, 1),
		"reason tamper":   strings.Replace(string(raw), "status alone never confirms", "status confirms", 1),
		"gate reasons null": strings.Replace(string(raw),
			`"gate":{"tripped":false,"reasons":[]}`, `"gate":{"tripped":false,"reasons":null}`, 1),
		"gate tripped no reasons": strings.Replace(string(raw),
			`"gate":{"tripped":false,"reasons":[]}`, `"gate":{"tripped":true,"reasons":[]}`, 1),
		"negative count": strings.Replace(string(raw), `"enforced":0`, `"enforced":-1`, 1),
		"duplicate gate key": strings.Replace(string(raw),
			`"gate":{"tripped":false`, `"gate":{"tripped":false,"tripped":false`, 1),
	}
	for name, forged := range badReports {
		if forged == string(raw) {
			t.Fatalf("%s: replacement did not apply", name)
		}
		if _, err := ParseReport([]byte(forged)); err == nil {
			t.Errorf("%s: ParseReport accepted", name)
		}
	}
}

func TestLaneAValidationBoundsRound2(t *testing.T) {
	c := base()
	c.Mutated.Status = 99
	laneBuildErr(t, "mutated status 99", c)
	c = base()
	c.Baseline.Status = 600
	laneBuildErr(t, "baseline status 600", c)
	c = base()
	c.ReadbackAfter = &Response{Status: 99}
	laneBuildErr(t, "readback status 99", c)
	c = base()
	c.Path = "/" + strings.Repeat("a", 2048)
	laneBuildErr(t, "path too long", c)
	c = base()
	c.ID = strings.Repeat("a", 257)
	laneBuildErr(t, "id too long", c)
	c = base()
	c.MutatedMethod = strings.Repeat("A", 33)
	laneBuildErr(t, "method too long", c)
	c = base()
	c.Kind = "verb-swap"
	laneBuildErr(t, "unknown kind", c)
	c = base()
	c.Owner = ""
	laneBuildErr(t, "empty owner", c)
	c = base()
	c.Path = "api/orders/42"
	laneBuildErr(t, "path no slash", c)

	// Large body with the marker at the end and many
	// markers: detection still works (smoke).
	c = base()
	c.PrivateMarkers = make([]string, 64)
	for i := range c.PrivateMarkers {
		c.PrivateMarkers[i] = "MARKER-NUMBER-" + string(rune('A'+i%26)) + string(rune('0'+i/26)) + "-padding"
	}
	c.PrivateMarkers[63] = marker
	c.Mutated = Response{Status: 200, Body: strings.Repeat("x", (1<<20)-len(marker)) + marker}
	laneWant(t, "large body marker at end", c, "confirmed")
}

func TestLaneARound3(t *testing.T) {
	// Quoted-printable marker forms.
	c := base()
	c.Mutated = Response{Status: 200, Body: "=43ANARY-OWNER-7f3a9c1e"}
	laneWant(t, "quoted printable marker", c, "confirmed")
	c.Mutated = Response{Status: 200, Body: "CANARY-OWNER-=\r\n7f3a9c1e"}
	laneWant(t, "quoted printable soft break", c, "confirmed")

	// Accepted safe-method mutation with an unusable
	// read-back pair is inconclusive, not no-effect:
	// the operator supplied state records and they
	// cannot decide.
	c = base()
	c.BaselineMethod, c.MutatedMethod = "POST", "GET"
	c.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	c.ReadbackBefore = &Response{Status: 200, Body: marker}
	c.ReadbackAfter = &Response{Status: 401, Body: "x"}
	laneWant(t, "GET accepted unusable readback", c, "inconclusive")

	// Mutated refusal stands even with unusable
	// read-back records.
	c = laneDeleteCase()
	c.Mutated = Response{Status: 405, Body: "x"}
	c.ReadbackAfter = &Response{Status: 401, Body: "x"}
	laneWant(t, "refusal with unusable readback", c, "enforced")

	// Exponent/float status spellings refused.
	for name, raw := range map[string]string{
		"status exponent": strings.Replace(laneValidInput, `"status":403`, `"status":4.03e2`, 1),
		"oversized input": strings.Repeat(" ", (32<<20)+1),
	} {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("%s: ParseInput accepted", name)
		}
	}
}

func TestLaneARound4(t *testing.T) {
	// Decomposed Unicode spelling of a marker is
	// receipt; accented owner folds to plain identity.
	c := base()
	c.PrivateMarkers = []string{"CANARY-CAFÉ-1234"}
	c.Mutated = Response{Status: 200, Body: "CANARY-CAFE\u0301-1234"}
	laneWant(t, "decomposed marker", c, "confirmed")
	c = base()
	c.Owner, c.Attacker = "álice", "alice"
	laneBuildErr(t, "accented owner identity", c)
	c = base()
	c.Owner, c.Attacker = "Mary Jane", "mary  jane"
	laneBuildErr(t, "space-collapsed identity", c)

	// Exact bound controls pass.
	c = base()
	c.ID = strings.Repeat("a", 256)
	c.Path = "/" + strings.Repeat("a", 2047)
	c.Mutated.Headers = map[string]string{}
	for i := 0; i < 128; i++ {
		c.Mutated.Headers["X-H-"+strings.Repeat("a", i%5)+string(rune('a'+i/5%26))+string(rune('0'+i%10))] = "x"
	}
	for len(c.Mutated.Headers) < 128 {
		c.Mutated.Headers["X-Extra-"+strings.Repeat("z", len(c.Mutated.Headers))] = "x"
	}
	laneWant(t, "exact bounds ok", c, "enforced")

	// No proof material: inconclusive even with a
	// marker-shaped body; planted-only refusal is
	// enforced.
	c = base()
	c.PrivateMarkers = nil
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "no proof material", c, "inconclusive")
	c = lanePlantedCase()
	c.PrivateMarkers = nil
	c.Mutated = Response{Status: 403, Body: "x"}
	c.ReadbackBefore, c.ReadbackAfter = nil, nil
	laneWant(t, "planted only refusal", c, "enforced")

	// Marker receipt on an accepted DELETE confirms
	// without read-back; effect plus marker plus
	// baseline echo confirms on the effect.
	c = base()
	c.BaselineMethod, c.MutatedMethod = "GET", "DELETE"
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "DELETE marker receipt", c, "confirmed")
	c = laneDeleteCase()
	c.Baseline = &Response{Status: 403, Body: marker}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "effect plus marker plus baseline echo", c, "confirmed")

	// Planted value in a read-back header counts as
	// stored-state evidence.
	c = lanePlantedCase()
	c.ReadbackAfter = &Response{Status: 200, Headers: map[string]string{"X-Note": planted}}
	laneWant(t, "planted in readback header", c, "confirmed")

	// ParseReport: leading-zero gate count and
	// homoglyph identity refused.
	rep := laneReport("confirmed", 403, 200, true, false)
	rep.Gate = Gate{Tripped: true, Reasons: []string{"confirmed 01 exceeds max 0"}}
	if err := laneParseReport(t, rep); err == nil {
		t.Error("leading-zero gate reason accepted")
	}
	rep = laneReport("confirmed", 403, 200, true, false)
	rep.Rows[0].Owner = "\u0430lice"
	rep.Rows[0].Attacker = "alice"
	if err := laneParseReport(t, rep); err == nil {
		t.Error("homoglyph identity report accepted")
	}

	// Full-size input builds and counts.
	cases := make([]Case, MaxCases)
	for i := range cases {
		cases[i] = base()
		cases[i].ID = "case-" + strings.Repeat("x", i%13) + "-" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26)) + string(rune('0'+i%10))
	}
	rep2, err := Build(Input{Cases: cases}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep2.Total != MaxCases || rep2.Enforced != MaxCases {
		t.Fatalf("full-size counts %+v", rep2)
	}
}

func TestLaneARound5(t *testing.T) {
	c := lanePlantedCase()
	c.ContentType = `Text/Plain; Charset="utf-8"`
	laneWant(t, "content type case and quoted param", c, "confirmed")

	for _, st := range []int{100, 101, 308, 599} {
		c = base()
		c.Mutated = Response{Status: st, Body: marker}
		laneWant(t, "mutated non-2xx marker", c, "inconclusive")
	}
	c = base()
	c.Baseline = &Response{Status: 599, Body: "x"}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline 599", c, "inconclusive")

	// Marker in both baseline and mutated refusals:
	// echo shape, inconclusive.
	c = base()
	c.Baseline = &Response{Status: 403, Body: marker}
	c.Mutated = Response{Status: 403, Body: marker}
	laneWant(t, "marker both refusals", c, "inconclusive")

	// OPTIONS 200 without Allow is still recon-shaped
	// spec behaviour; HEAD 200 with any 2xx baseline
	// is spec behaviour.
	c = base()
	c.MutatedMethod = "OPTIONS"
	c.Mutated = Response{Status: 200}
	laneWant(t, "OPTIONS 200 no allow", c, "spec_behaviour")
	c = base()
	c.MutatedMethod = "HEAD"
	c.BaselineMethod = "POST"
	c.Baseline = &Response{Status: 201, Body: "x"}
	c.Mutated = Response{Status: 200}
	laneWant(t, "HEAD 200 baseline POST 201", c, "spec_behaviour")

	// BOM-split marker in body is receipt.
	c = base()
	c.Mutated = Response{Status: 200, Body: "CANARY\ufeff-OWNER-7f3a9c1e"}
	laneWant(t, "bom split marker", c, "confirmed")

	// JSON escape spellings of keys/values decode to
	// the same record.
	raw := strings.Replace(laneValidInput, `"cases"`, `"cas\u0065s"`, 1)
	raw = strings.Replace(raw, `"/api/orders/42"`, `"\/api\/orders\/42"`, 1)
	in, err := ParseInput([]byte(raw))
	if err != nil {
		t.Fatalf("escaped key/path refused: %v", err)
	}
	rep, err := Build(in, Options{})
	if err != nil || rep.Enforced != 1 {
		t.Fatalf("escaped input build: %+v %v", rep, err)
	}
}

// Invariant sweep: across status/proof/read-back
// combinations, verdicts must keep their defining
// properties and every built report must reparse.
func TestLaneAInvariantSweep(t *testing.T) {
	baselineStatuses := []int{0, 200, 204, 301, 400, 403, 404, 422, 429, 500, 501}
	mutatedStatuses := []int{200, 201, 204, 301, 400, 403, 404, 405, 406, 410, 415, 422, 429, 500, 501}
	methods := [][3]string{
		{"GET", "PUT", ""}, {"GET", "GET", ""}, {"DELETE", "POST", "DELETE"},
		{"GET", "HEAD", ""}, {"GET", "OPTIONS", ""}, {"OPTIONS", "GET", ""},
		{"POST", "POST", ""},
	}
	checked := 0
	for _, m := range methods {
		for _, bs := range baselineStatuses {
			for _, ms := range mutatedStatuses {
				for _, markerInMutated := range []bool{false, true} {
					for _, readback := range []int{0, 1, 2} {
						c := base()
						c.BaselineMethod, c.MutatedMethod = m[0], m[1]
						if m[2] != "" {
							c.Kind, c.Override = "method_override", m[2]
						}
						if bs == 0 {
							c.Baseline = nil
						} else {
							c.Baseline = &Response{Status: bs, Body: "x"}
						}
						c.Mutated = Response{Status: ms, Body: "x"}
						if markerInMutated {
							c.Mutated.Body = marker
						}
						switch readback {
						case 1: // delete-effect shape
							c.ReadbackBefore = &Response{Status: 200, Body: marker}
							c.ReadbackAfter = &Response{Status: 404, Body: "gone"}
						case 2: // unusable read-back
							c.ReadbackBefore = &Response{Status: 200, Body: marker}
							c.ReadbackAfter = &Response{Status: 401, Body: "x"}
						}
						rep, err := Build(Input{Cases: []Case{c}}, Options{})
						if err != nil {
							t.Fatalf("build %v bs=%d ms=%d: %v", m, bs, ms, err)
						}
						row := rep.Rows[0]
						proof := row.MarkerInMutated || row.StateEffect
						switch row.Verdict {
						case "confirmed":
							if !isRefusal(bs) || !is2xx(ms) || !proof {
								t.Fatalf("confirmed invariant broken: %v bs=%d ms=%d row=%+v", m, bs, ms, row)
							}
						case "enforced":
							if !isRefusal(ms) || proof {
								t.Fatalf("enforced invariant broken: %v bs=%d ms=%d row=%+v", m, bs, ms, row)
							}
						case "spec_behaviour", "accepted_no_effect":
							if !is2xx(ms) || proof {
								t.Fatalf("%s invariant broken: %v bs=%d ms=%d row=%+v", row.Verdict, m, bs, ms, row)
							}
						case "already_accessible":
							if !is2xx(ms) || !proof {
								t.Fatalf("already invariant broken: %v bs=%d ms=%d row=%+v", m, bs, ms, row)
							}
						case "inconclusive":
						default:
							t.Fatalf("unknown verdict %q", row.Verdict)
						}
						raw, _ := json.Marshal(rep)
						if _, err := ParseReport(raw); err != nil {
							t.Fatalf("built report does not reparse: %v bs=%d ms=%d verdict=%s: %v", m, bs, ms, row.Verdict, err)
						}
						checked++
					}
				}
			}
		}
	}
	if checked < 5000 {
		t.Fatalf("sweep too small: %d", checked)
	}
}

func TestLaneARound6(t *testing.T) {
	// Gone read-back still echoing the marker in a
	// header is unusable, not a verified delete.
	c := laneDeleteCase()
	c.ReadbackAfter = &Response{Status: 404, Headers: map[string]string{"X-Owner-Note": marker}}
	laneWant(t, "delete after gone but marker echo", c, "inconclusive")

	// Planted already in before-header: no effect.
	c = lanePlantedCase()
	c.ReadbackBefore = &Response{Status: 200, Headers: map[string]string{"X-Note": planted}}
	laneWant(t, "planted before header", c, "accepted_no_effect")

	// Marker with base64 alphabet characters, exact
	// and encoded.
	c = base()
	c.PrivateMarkers = []string{"CANARY+/=OWNER-123"}
	c.Mutated = Response{Status: 200, Body: "CANARY+/=OWNER-123"}
	laneWant(t, "special char marker exact", c, "confirmed")
	c.Mutated = Response{Status: 200, Body: base64.StdEncoding.EncodeToString([]byte("zzCANARY+/=OWNER-123zz"))}
	laneWant(t, "special char marker base64", c, "confirmed")

	// Invalid UTF-8 anywhere is refused.
	c = base()
	c.Mutated.Body = "\xff\xfe"
	laneBuildErr(t, "mutated body invalid utf8", c)
	c = base()
	c.Owner = "ali\xffce"
	laneBuildErr(t, "owner invalid utf8", c)
	if _, err := ParseInput([]byte{0xff, 0xfe}); err == nil {
		t.Error("invalid UTF-8 input accepted")
	}
	if _, err := ParseReport([]byte{0xff, 0xfe}); err == nil {
		t.Error("invalid UTF-8 report accepted")
	}

	// Duplicate row key refused.
	raw, _ := json.Marshal(laneReport("confirmed", 403, 200, true, false))
	dup := strings.Replace(string(raw), `"id":"c1"`, `"id":"c1","id":"c2"`, 1)
	if _, err := ParseReport([]byte(dup)); err == nil {
		t.Error("duplicate row key accepted")
	}

	// Gate: already_accessible does not trip
	// fail-on-confirmed.
	already := base()
	already.Baseline = &Response{Status: 200, Body: marker}
	already.Mutated = Response{Status: 200, Body: marker}
	rep, err := Build(Input{Cases: []Case{already}}, Options{FailOnConfirmed: true})
	if err != nil || rep.Gate.Tripped || rep.AlreadyAccessible != 1 {
		t.Fatalf("already gate: %+v %v", rep, err)
	}
}

func TestLaneANestedEncodedMarkers(t *testing.T) {
	inner := base64.StdEncoding.EncodeToString([]byte(marker))
	c := base()
	c.Mutated = Response{Status: 200, Body: base64.StdEncoding.EncodeToString([]byte(inner))}
	laneWant(t, "double base64 marker", c, "confirmed")

	var gz bytes.Buffer
	gw := gzip.NewWriter(&gz)
	_, _ = gw.Write([]byte("note:" + marker))
	_ = gw.Close()
	c = base()
	c.Mutated = Response{Status: 200, Body: base64.StdEncoding.EncodeToString(gz.Bytes())}
	laneWant(t, "gzip base64 marker", c, "confirmed")

	var zl bytes.Buffer
	zw := zlib.NewWriter(&zl)
	_, _ = zw.Write([]byte(marker))
	_ = zw.Close()
	c = base()
	c.Mutated = Response{Status: 200, Body: base64.StdEncoding.EncodeToString(zl.Bytes())}
	laneWant(t, "zlib base64 marker", c, "confirmed")

	// Negative control: gzip of other content.
	var gz2 bytes.Buffer
	gw2 := gzip.NewWriter(&gz2)
	_, _ = gw2.Write([]byte("note:public"))
	_ = gw2.Close()
	c = base()
	c.Mutated = Response{Status: 200, Body: base64.StdEncoding.EncodeToString(gz2.Bytes())}
	laneWant(t, "gzip other content", c, "accepted_no_effect")
}

func TestLaneARound7(t *testing.T) {
	bad := map[string]string{
		"override number":      strings.Replace(laneValidInput, `"mutated_method":"PUT"`, `"mutated_method":"PUT","override":7`, 1),
		"content type array":   strings.Replace(laneValidInput, `"mutated_method":"PUT"`, `"mutated_method":"PUT","content_type":[]`, 1),
		"marker element num":   strings.Replace(laneValidInput, `"private_markers":["CANARY-OWNER-7f3a9c1e"]`, `"private_markers":[123]`, 1),
		"baseline resp array":  strings.Replace(laneValidInput, `"baseline_response":{"status":403,"body":"x"}`, `"baseline_response":[]`, 1),
		"mutated resp null":    strings.Replace(laneValidInput, `"mutated_response":{"status":405,"body":"y"}`, `"mutated_response":null`, 1),
		"headers value number": strings.Replace(laneValidInput, `"mutated_response":{"status":405,"body":"y"}`, `"mutated_response":{"status":405,"body":"y","headers":{"X-N":7}}`, 1),
	}
	for name, raw := range bad {
		if _, err := ParseInput([]byte(raw)); err == nil {
			t.Errorf("%s: ParseInput accepted", name)
		}
	}
	// Optional read-backs may be null.
	ok := strings.Replace(laneValidInput, `"mutated_response"`, `"readback_before":null,"readback_after":null,"mutated_response"`, 1)
	if _, err := ParseInput([]byte(ok)); err != nil {
		t.Errorf("null read-backs refused: %v", err)
	}

	rep := laneReport("confirmed", 403, 200, true, false)
	raw, _ := json.Marshal(rep)
	for name, forged := range map[string]string{
		"rows null element": strings.Replace(string(raw), `"rows":[{`, `"rows":[null,{`, 1),
		"notice number":     strings.Replace(string(raw), `"notice":"`+Notice+`"`, `"notice":7`, 1),
		"tripped string":    strings.Replace(string(raw), `"tripped":false`, `"tripped":"false"`, 1),
		"reasons null elem": strings.Replace(string(raw), `"reasons":[]`, `"reasons":[null]`, 1),
	} {
		if _, err := ParseReport([]byte(forged)); err == nil {
			t.Errorf("%s: ParseReport accepted", name)
		}
	}

	// Refusal-class baselines added in lane A confirm;
	// mutated refusal enforces regardless of baseline.
	for _, st := range []int{406, 410} {
		c := base()
		c.Baseline = &Response{Status: st, Body: "x"}
		c.Mutated = Response{Status: 200, Body: marker}
		laneWant(t, "baseline refusal class confirms", c, "confirmed")
	}
	c := base()
	c.Baseline = &Response{Status: 200, Body: "x"}
	c.Mutated = Response{Status: 501, Body: "x"}
	laneWant(t, "mutated 501 enforced", c, "enforced")

	// Override to OPTIONS with a delete effect
	// confirms; HEAD override header marker confirms.
	c = laneDeleteCase()
	c.Override = "OPTIONS"
	laneWant(t, "override OPTIONS delete effect", c, "confirmed")
	c = base()
	c.Kind, c.MutatedMethod, c.Override = "method_override", "POST", "HEAD"
	c.Mutated = Response{Status: 200, Headers: map[string]string{"X-Owner-Note": marker}}
	laneWant(t, "override HEAD marker", c, "confirmed")
}

func TestLaneALiteralSurrogateText(t *testing.T) {
	// Escaped backslash + uXXXX is literal text, not a
	// lone surrogate.
	raw := strings.Replace(laneValidInput, `"body":"x"`, `"body":"\\ud800"`, 1)
	if _, err := ParseInput([]byte(raw)); err != nil {
		t.Fatalf("literal surrogate text refused: %v", err)
	}
	raw = strings.Replace(laneValidInput, `"body":"x"`, `"body":"\udc00"`, 1)
	if _, err := ParseInput([]byte(raw)); err == nil {
		t.Fatal("lone low surrogate accepted")
	}
}

func TestLaneAConcurrentBuildAndCacheEviction(t *testing.T) {
	// Concurrent builds share the marker-forms cache.
	done := make(chan error, 8)
	for g := 0; g < 8; g++ {
		go func() {
			for i := 0; i < 50; i++ {
				c := base()
				c.Mutated = Response{Status: 200, Body: marker}
				rep, err := Build(Input{Cases: []Case{c}}, Options{})
				if err != nil || rep.Confirmed != 1 {
					done <- err
					return
				}
			}
			done <- nil
		}()
	}
	for g := 0; g < 8; g++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}

	// More distinct markers than the forms cache holds:
	// eviction keeps Build correct.
	cases := make([]Case, 70)
	for i := range cases {
		cases[i] = base()
		cases[i].ID = "evict-" + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('0'+i%10))
		cases[i].PrivateMarkers = make([]string, 64)
		for j := range cases[i].PrivateMarkers {
			cases[i].PrivateMarkers[j] = "MARKER-" + string(rune('A'+i%26)) + string(rune('A'+j%26)) + "-" +
				string(rune('0'+i%10)) + string(rune('0'+j%10)) + "-unique-padding"
		}
	}
	rep, err := Build(Input{Cases: cases}, Options{})
	if err != nil || rep.Enforced != 70 {
		t.Fatalf("cache eviction build: %+v %v", rep, err)
	}
}
