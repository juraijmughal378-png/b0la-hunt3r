package mutationaudit

// Lane E wave2 (2027-01-01): report rows carry
// baseline/mutated/override methods, content types,
// baseline-marker receipt and read-back
// conclusiveness so ParseReport can refuse
// verdict/method combinations Build cannot produce
// (no-mutation confirmed, HEAD/OPTIONS spec forgeries,
// accepted HEAD/OPTIONS/DELETE-without-conclusive-
// read-back, already_accessible without baseline
// marker, clean verdicts hiding a baseline marker,
// state effect without conclusive read-back).
// Markers split across JSON fields/keys, form fields
// and headers, and ROT13/reversed/atbash/separator-
// split/byte-array forms, are receipt; partial and
// cross-response split receipt is inconclusive, never
// clean. Positive controls included throughout.

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func laneERow(verdict string, baseline, mutated int, markerF, effect bool) Report {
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
	default:
		rep.Inconclusive = 1
	}
	return rep
}

func laneEParse(t *testing.T, rep Report) error {
	t.Helper()
	raw, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	_, err = ParseReport(raw)
	return err
}

func TestLaneERowCarriesMethods(t *testing.T) {
	c := laneDeleteCase()
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := rep.Rows[0]
	if r.BaselineMethod != "DELETE" || r.MutatedMethod != "POST" || r.Override != "DELETE" {
		t.Fatalf("row methods %+v", r)
	}
	if !r.ReadbackConclusive || !r.StateEffect {
		t.Fatalf("row conclusive %+v", r)
	}
	raw, _ := json.Marshal(rep)
	for _, key := range []string{`"baseline_method":"DELETE"`, `"mutated_method":"POST"`,
		`"override":"DELETE"`, `"readback_conclusive":true`} {
		if !strings.Contains(string(raw), key) {
			t.Errorf("report JSON missing %s: %s", key, raw)
		}
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("built report does not reparse: %v", err)
	}
	// Non-override rows omit override; schema stays 1.
	c2 := base()
	c2.Mutated = Response{Status: 200, Body: marker}
	rep2, err := Build(Input{Cases: []Case{c2}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw2, _ := json.Marshal(rep2)
	if strings.Contains(string(raw2), `"override"`) {
		t.Errorf("non-override row carries override: %s", raw2)
	}
	if rep2.SchemaVersion != 1 || rep2.Rows[0].BaselineMethod != "GET" || rep2.Rows[0].MutatedMethod != "PUT" {
		t.Fatalf("schema/methods %+v", rep2.Rows[0])
	}
	// RenderText names the methods.
	if text := RenderText(rep); !strings.Contains(text, "baseline_method=DELETE mutated_method=POST override=DELETE") {
		t.Errorf("render missing methods:\n%s", text)
	}
}

func TestLaneEParseReportMethodForgeries(t *testing.T) {
	// Positive controls: honest shapes per verdict.
	positives := map[string]Report{}
	positives["confirmed verb swap"] = laneERow("confirmed", 403, 200, true, false)
	r := laneERow("confirmed", 403, 204, false, true)
	r.Rows[0].Kind, r.Rows[0].BaselineMethod, r.Rows[0].MutatedMethod, r.Rows[0].Override =
		"method_override", "DELETE", "POST", "DELETE"
	positives["confirmed override delete effect"] = r
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].Kind, r.Rows[0].BaselineMethod, r.Rows[0].MutatedMethod =
		"content_type_swap", "OPTIONS", "OPTIONS"
	r.Rows[0].ContentType = "text/plain"
	positives["confirmed content swap on OPTIONS"] = r
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].MutatedMethod = "HEAD"
	positives["confirmed HEAD header leak"] = r
	r = laneERow("spec_behaviour", 403, 200, false, false)
	r.Rows[0].MutatedMethod = "OPTIONS"
	positives["spec OPTIONS baseline refused"] = r
	r = laneERow("spec_behaviour", 200, 200, false, false)
	r.Rows[0].MutatedMethod = "HEAD"
	positives["spec HEAD baseline allowed"] = r
	r = laneERow("spec_behaviour", 403, 200, false, false)
	r.Rows[0].Kind, r.Rows[0].MutatedMethod, r.Rows[0].Override = "method_override", "POST", "OPTIONS"
	positives["spec override OPTIONS"] = r
	positives["accepted PUT no readback"] = laneERow("accepted_no_effect", 403, 200, false, false)
	r = laneERow("accepted_no_effect", 403, 204, false, false)
	r.Rows[0].BaselineMethod, r.Rows[0].MutatedMethod = "DELETE", "DELETE"
	r.Rows[0].Kind = "duplicate_field"
	r.Rows[0].ReadbackConclusive = true
	positives["accepted DELETE conclusive readback"] = r
	r = laneERow("already_accessible", 403, 200, true, false)
	r.Rows[0].BaselineMarker = true
	positives["already marker only"] = r
	positives["enforced no mutation"] = func() Report {
		r := laneERow("enforced", 403, 403, false, false)
		r.Rows[0].MutatedMethod = "GET"
		return r
	}()
	r = laneERow("inconclusive", 403, 403, false, true)
	positives["inconclusive effect refused mutation"] = r
	for name, rep := range positives {
		if err := laneEParse(t, rep); err != nil {
			t.Errorf("honest %s refused: %v", name, err)
		}
	}

	forged := map[string]Report{}
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].MutatedMethod = "GET"
	forged["confirmed verb_swap no mutation"] = r
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].Kind, r.Rows[0].BaselineMethod, r.Rows[0].MutatedMethod, r.Rows[0].Override =
		"method_override", "POST", "POST", "POST"
	forged["confirmed override no-op"] = r
	r = laneERow("confirmed", 405, 200, true, false)
	r.Rows[0].BaselineMethod = "OPTIONS"
	forged["confirmed OPTIONS baseline control"] = r
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].BaselineMethod = "HEAD"
	forged["confirmed HEAD baseline control"] = r
	// spec_behaviour is only HEAD/OPTIONS effective method.
	forged["spec PUT"] = laneERow("spec_behaviour", 403, 200, false, false)
	r = laneERow("spec_behaviour", 403, 200, false, false)
	r.Rows[0].MutatedMethod = "HEAD"
	forged["spec HEAD baseline refused"] = r
	r = laneERow("spec_behaviour", 403, 200, false, false)
	r.Rows[0].Kind, r.Rows[0].MutatedMethod, r.Rows[0].Override = "method_override", "POST", "PUT"
	forged["spec override PUT"] = r
	r = laneERow("spec_behaviour", 403, 200, false, false)
	r.Rows[0].Kind, r.Rows[0].MutatedMethod, r.Rows[0].Override = "method_override", "OPTIONS", "PUT"
	forged["spec OPTIONS transport PUT override"] = r
	// accepted_no_effect is never HEAD/OPTIONS, and an
	// accepted DELETE needs a conclusive read-back.
	r = laneERow("accepted_no_effect", 200, 200, false, false)
	r.Rows[0].MutatedMethod = "HEAD"
	forged["accepted HEAD"] = r
	r = laneERow("accepted_no_effect", 403, 200, false, false)
	r.Rows[0].MutatedMethod = "OPTIONS"
	forged["accepted OPTIONS"] = r
	r = laneERow("accepted_no_effect", 403, 204, false, false)
	r.Rows[0].BaselineMethod, r.Rows[0].MutatedMethod = "GET", "DELETE"
	forged["accepted DELETE no conclusive readback"] = r
	r = laneERow("accepted_no_effect", 403, 204, false, false)
	r.Rows[0].Kind, r.Rows[0].BaselineMethod, r.Rows[0].MutatedMethod, r.Rows[0].Override =
		"method_override", "DELETE", "POST", "DELETE"
	forged["accepted override DELETE no conclusive readback"] = r
	// already_accessible is marker-only proof.
	forged["already effect only"] = laneERow("already_accessible", 200, 200, false, true)
	forged["already marker plus effect"] = laneERow("already_accessible", 200, 200, true, true)
	// State effect implies a conclusive read-back pair.
	r = laneERow("confirmed", 403, 204, false, true)
	r.Rows[0].ReadbackConclusive = false
	forged["confirmed effect not conclusive"] = r
	r = laneERow("inconclusive", 403, 403, false, true)
	r.Rows[0].ReadbackConclusive = false
	forged["inconclusive effect not conclusive"] = r
	// Method field coherence.
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].BaselineMethod = ""
	forged["missing baseline method"] = r
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].MutatedMethod = "put"
	forged["lowercase mutated method"] = r
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].Override = "DELETE"
	forged["override on verb_swap row"] = r
	r = laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].Kind = "method_override"
	forged["method_override row without override"] = r
	for name, rep := range forged {
		if err := laneEParse(t, rep); err == nil {
			t.Errorf("%s: forged report accepted", name)
		}
	}

	// A pre-wave2 report shape (no method keys) is
	// refused, not silently trusted: regenerate it.
	raw, _ := json.Marshal(laneERow("confirmed", 403, 200, true, false))
	old := strings.Replace(string(raw), `"baseline_method":"GET",`, ``, 1)
	old = strings.Replace(old, `"mutated_method":"PUT",`, ``, 1)
	old = strings.Replace(old, `"readback_conclusive":false,`, ``, 1)
	if old == string(raw) {
		t.Fatal("old-shape replacement did not apply")
	}
	// readback_conclusive=false is the zero value, so
	// its absence alone is indistinguishable; the
	// method keys are what must be present.
	if _, err := ParseReport([]byte(old)); err == nil {
		t.Error("report without method fields accepted")
	}
	// Case-variant method key refused.
	bad := strings.Replace(string(raw), `"baseline_method"`, `"Baseline_Method"`, 1)
	if _, err := ParseReport([]byte(bad)); err == nil {
		t.Error("case-variant baseline_method accepted")
	}
}

func TestLaneESplitAndTransformedMarkers(t *testing.T) {
	rot13 := func(s string) string {
		return strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return 'a' + (r-'a'+13)%26
			case r >= 'A' && r <= 'Z':
				return 'A' + (r-'A'+13)%26
			}
			return r
		}, s)
	}
	reversed := func(s string) string {
		b := []byte(s)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return string(b)
	}
	atbash := func(s string) string {
		return strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z':
				return 'z' - (r - 'a')
			case r >= 'A' && r <= 'Z':
				return 'Z' - (r - 'A')
			}
			return r
		}, s)
	}
	wrapped := base64.StdEncoding.EncodeToString([]byte("prefix-" + marker + "-suffix"))
	var wrappedLines []string
	for len(wrapped) > 16 {
		wrappedLines = append(wrappedLines, wrapped[:16])
		wrapped = wrapped[16:]
	}
	wrappedLines = append(wrappedLines, wrapped)
	hexSpaced := ""
	for i := 0; i < len(marker); i++ {
		if i > 0 {
			hexSpaced += " "
		}
		hexSpaced += string("0123456789abcdef"[marker[i]>>4]) + string("0123456789abcdef"[marker[i]&15])
	}

	bodies := map[string]string{
		"json fields split":      `{"a":"CANARY-OWNER-","b":"7f3a9c1e"}`,
		"json array split":       `{"parts":["CANARY-","OWNER-","7f3a9c1e"]}`,
		"json nested split":      `{"x":{"a":"CANARY-OWNER-"},"y":["7f3a9c1e"]}`,
		"json char array":        `["C","A","N","A","R","Y","-","O","W","N","E","R","-","7","f","3","a","9","c","1","e"]`,
		"json split encoded":     `{"a":"%43ANARY-OWNER-","b":"7f3a9c1e"}`,
		"json split unicode esc": `{"a":"CANARY-OWNER-","b":"7f3a9c1\u0065"}`,
		"rot13":                  rot13(marker),
		"rot13 lower":            strings.ToLower(rot13(marker)),
		"reversed":               reversed(marker),
		"reversed lower":         strings.ToLower(reversed(marker)),
		"atbash":                 atbash(marker),
		"spaced letters":         "C A N A R Y - O W N E R - 7 f 3 a 9 c 1 e",
		"dot separators":         "CANARY.OWNER.7f3a9c1e",
		"underscore separators":  "CANARY_OWNER_7f3a9c1e",
		"no separators":          "canaryowner7f3a9c1e",
		"wrapped base64":         strings.Join(wrappedLines, "\n"),
		"hex spaced":             hexSpaced,
		"hex colon":              strings.ReplaceAll(hexSpaced, " ", ":"),
	}
	for name, body := range bodies {
		c := base()
		c.Mutated = Response{Status: 200, Body: body}
		laneWant(t, name, c, "confirmed")
	}

	// Split across header values, and body + header.
	c := base()
	c.Mutated = Response{Status: 200, Headers: map[string]string{
		"X-A": "CANARY-OWNER-", "X-B": "7f3a9c1e"}}
	laneWant(t, "split across headers", c, "confirmed")
	c = base()
	c.Mutated = Response{Status: 200, Body: "note=CANARY-OWNER-",
		Headers: map[string]string{"X-B": "7f3a9c1e"}}
	laneWant(t, "split body and header", c, "confirmed")

	// Transformed marker in the baseline is already
	// received, not mutation proof.
	c = base()
	c.Baseline = &Response{Status: 403, Body: rot13(marker)}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline rot13 echo", c, "already_accessible")
	c = base()
	c.Baseline = &Response{Status: 403, Body: `{"a":"CANARY-OWNER-","b":"7f3a9c1e"}`}
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "baseline json split echo", c, "already_accessible")

	// Split planted value in read-back confirms; split
	// marker in delete before-record confirms.
	c = lanePlantedCase()
	c.ReadbackAfter = &Response{Status: 200, Body: `{"a":"PLANTED-ATTACKER-","b":"9b2d"}`}
	laneWant(t, "planted json split readback", c, "confirmed")
	c = laneDeleteCase()
	c.ReadbackBefore = &Response{Status: 200, Body: `{"a":"CANARY-OWNER-","b":"7f3a9c1e"}`}
	laneWant(t, "delete before json split", c, "confirmed")

	// Negative controls: transformed/split forms of a
	// different value, and fragments that do not join
	// to the marker, must not confirm.
	for name, body := range map[string]string{
		"json split other":  `{"a":"CANARY-OWNER-","b":"00000000"}`,
		"rot13 other":       rot13("CANARY-OWNER-00000000"),
		"reversed other":    reversed("CANARY-OWNER-00000000"),
		"atbash other":      atbash("CANARY-OWNER-00000000"),
		"spaced other":      "C A N A R Y - O W N E R - 0 0 0 0 0 0 0 0",
		"wrapped b64 other": base64.StdEncoding.EncodeToString([]byte("prefix-CANARY-OWNER-00000000-suffix")),
		"hex spaced other":  strings.ReplaceAll(hexSpaced, "37", "30"),
	} {
		c := base()
		c.Mutated = Response{Status: 200, Body: body}
		laneWant(t, "near miss "+name, c, "accepted_no_effect")
	}
}

func TestLaneEWeakProofAndMethodLabel(t *testing.T) {
	// Low-diversity markers/planted values occur in
	// ordinary bodies by chance; they are not proof
	// material.
	for _, m := range []string{"AAAAAAAA", "abababab", "--------", "12121212"} {
		c := base()
		c.PrivateMarkers = []string{m}
		c.Mutated = Response{Status: 200, Body: m}
		laneBuildErr(t, "weak marker "+m, c)
	}
	c := lanePlantedCase()
	c.PlantedValue = "zzzzzzzz"
	laneBuildErr(t, "weak planted", c)
	// Positive: 8-char diverse marker still works.
	c = base()
	c.PrivateMarkers = []string{"ABCD1234"}
	c.Mutated = Response{Status: 200, Body: "ABCD1234"}
	laneWant(t, "diverse 8-char marker", c, "confirmed")

	// A marker spelled like a method must not ride in
	// a method field into the published row.
	c = base()
	c.PrivateMarkers = []string{"PRIVATE-CANARY"}
	c.BaselineMethod = "PRIVATE-CANARY"
	laneBuildErr(t, "marker as baseline method", c)
	c = base()
	c.PrivateMarkers = []string{"PRIVATE-CANARY"}
	c.MutatedMethod = "PRIVATE-CANARY"
	laneBuildErr(t, "marker as mutated method", c)
	c = base()
	c.Kind, c.MutatedMethod, c.Override = "method_override", "POST", "PRIVATE-CANARY"
	c.PrivateMarkers = []string{"PRIVATE-CANARY"}
	laneBuildErr(t, "marker as override", c)
	// ROT13/reversed marker in a label is still the
	// marker in decodable form.
	c = base()
	c.Path = "/api/PNANEL-BJARE-7s3n9p1r" // ROT13 of marker letters
	laneBuildErr(t, "rot13 marker in path", c)
}

func TestLaneERoundTripAllVerdicts(t *testing.T) {
	// Every verdict Build produces, with methods, must
	// reparse — including accepted DELETE with a
	// conclusive read-back and spec HEAD/OPTIONS.
	delAccepted := laneDeleteCase()
	delAccepted.ReadbackAfter = &Response{Status: 200, Body: marker}
	headSpec := base()
	headSpec.MutatedMethod = "HEAD"
	headSpec.Baseline = &Response{Status: 200, Body: "x"}
	headSpec.Mutated = Response{Status: 200}
	optSpec := base()
	optSpec.MutatedMethod = "OPTIONS"
	optSpec.Mutated = Response{Status: 200, Headers: map[string]string{"Allow": "GET"}}
	confirmed := base()
	confirmed.Mutated = Response{Status: 200, Body: marker}
	already := base()
	already.Baseline = &Response{Status: 403, Body: marker}
	already.Mutated = Response{Status: 200, Body: marker}
	accepted := base()
	accepted.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	noMut := base()
	noMut.MutatedMethod = "GET"
	noMut.Mutated = Response{Status: 200, Body: marker}
	cases := []Case{base(), confirmed, already, accepted, delAccepted, headSpec, optSpec, noMut, laneDeleteCase(), lanePlantedCase()}
	for i := range cases {
		cases[i].ID = "e" + string(rune('a'+i))
	}
	rep, err := Build(Input{Cases: cases}, Options{FailOnConfirmed: true, FailOnInconclusive: true})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("built report does not reparse: %v\n%s", err, raw)
	}
	want := map[string]int{"enforced": 1, "confirmed": 3, "already_accessible": 1,
		"accepted_no_effect": 2, "spec_behaviour": 2, "inconclusive": 1}
	got := map[string]int{}
	for _, r := range rep.Rows {
		got[r.Verdict]++
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("verdict %s count %d want %d (all %v)", k, got[k], v, got)
		}
	}
}

// --- round 2 ---

func TestLaneEBaselineMarkerNotHidden(t *testing.T) {
	// Baseline already received the marker: a mutated
	// refusal / spec / accepted response without the
	// marker must not hide the baseline access behind
	// enforced/spec_behaviour/accepted_no_effect.
	c := base()
	c.Baseline = &Response{Status: 403, Body: "denied for " + marker}
	c.Mutated = Response{Status: 405, Body: "x"}
	laneWant(t, "baseline marker mutated refusal", c, "already_accessible")
	c.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	laneWant(t, "baseline marker mutated accepted", c, "already_accessible")
	c.MutatedMethod = "OPTIONS"
	c.Mutated = Response{Status: 200, Headers: map[string]string{"Allow": "GET"}}
	laneWant(t, "baseline marker mutated OPTIONS", c, "already_accessible")
	c = base()
	c.Baseline = &Response{Status: 200, Body: marker}
	c.Mutated = Response{Status: 500, Body: "x"}
	laneWant(t, "baseline marker mutated error", c, "already_accessible")

	// Row carries baseline_marker; ParseReport refuses
	// already_accessible without it and enforced with it.
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Rows[0].BaselineMarker {
		t.Fatalf("row baseline_marker not set: %+v", rep.Rows[0])
	}
	raw, _ := json.Marshal(rep)
	if !strings.Contains(string(raw), `"baseline_marker":true`) {
		t.Errorf("report JSON missing baseline_marker: %s", raw)
	}
	if _, err := ParseReport(raw); err != nil {
		t.Fatalf("built already report does not reparse: %v", err)
	}
	r := laneERow("already_accessible", 403, 200, true, false)
	if err := laneEParse(t, r); err == nil {
		t.Error("already_accessible without baseline_marker accepted")
	}
	r.Rows[0].BaselineMarker = true
	if err := laneEParse(t, r); err != nil {
		t.Errorf("honest already_accessible refused: %v", err)
	}
	r = laneERow("enforced", 403, 405, false, false)
	r.Rows[0].BaselineMarker = true
	if err := laneEParse(t, r); err == nil {
		t.Error("enforced with baseline_marker accepted")
	}
	// Positive controls unchanged: clean baseline
	// refusal enforces; delete effect despite baseline
	// echo still confirms.
	laneWant(t, "clean baseline enforced", base(), "enforced")
	c = laneDeleteCase()
	c.Baseline = &Response{Status: 403, Body: marker}
	laneWant(t, "delete effect baseline echo", c, "confirmed")
}

func TestLaneECrossResponseSplit(t *testing.T) {
	// Marker halves split across baseline and mutated
	// responses: neither alone is receipt, together
	// they reassemble, so a clean verdict is false.
	c := base()
	c.Baseline = &Response{Status: 403, Body: "denied CANARY-OWNER-"}
	c.Mutated = Response{Status: 200, Body: "7f3a9c1e"}
	laneWant(t, "split baseline mutated accepted", c, "inconclusive")
	c.Mutated = Response{Status: 405, Body: "7f3a9c1e"}
	laneWant(t, "split baseline mutated refusal", c, "inconclusive")
	c = base()
	c.Baseline = &Response{Status: 403, Body: "7f3a9c1e"}
	c.Mutated = Response{Status: 200, Body: "CANARY-OWNER-"}
	laneWant(t, "split reverse order", c, "inconclusive")
	// Negative control: unrelated suffix stays accepted.
	c = base()
	c.Baseline = &Response{Status: 403, Body: "denied CANARY-OWNER-"}
	c.Mutated = Response{Status: 200, Body: "00000000"}
	laneWant(t, "split unrelated suffix", c, "accepted_no_effect")
}

func TestLaneEContentTypeNoMutation(t *testing.T) {
	// A content_type_swap whose recorded baseline
	// content type equals the mutated one is no
	// mutation, like a same-method verb_swap.
	c := lanePlantedCase()
	c.BaselineContentType = "text/plain"
	laneWant(t, "content swap same baseline type", c, "inconclusive")
	c.BaselineContentType = "Text/Plain"
	laneWant(t, "content swap same type folded", c, "inconclusive")
	c.BaselineContentType = "application/json"
	laneWant(t, "content swap different baseline type", c, "confirmed")
	// Absent baseline type: operator assertion stands
	// (positive control, existing behaviour).
	c.BaselineContentType = ""
	laneWant(t, "content swap no baseline type", c, "confirmed")
	// Baseline type on a non-swap kind is incoherent.
	c = base()
	c.BaselineContentType = "text/plain"
	laneBuildErr(t, "baseline content type on verb_swap", c)
	c = lanePlantedCase()
	c.BaselineContentType = "not a type"
	laneBuildErr(t, "invalid baseline content type", c)

	// Rows carry content types; ParseReport refuses a
	// swap row without one and a confirmed same-type
	// swap.
	rep, err := Build(Input{Cases: []Case{lanePlantedCase()}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Rows[0].ContentType != "text/plain" {
		t.Fatalf("row content_type %+v", rep.Rows[0])
	}
	r := laneERow("confirmed", 403, 200, true, false)
	r.Rows[0].Kind = "content_type_swap"
	r.Rows[0].MutatedMethod = "GET"
	if err := laneEParse(t, r); err == nil {
		t.Error("content_type_swap row without content_type accepted")
	}
	r.Rows[0].ContentType = "text/plain"
	r.Rows[0].BaselineContentType = "text/plain"
	if err := laneEParse(t, r); err == nil {
		t.Error("confirmed same-type content swap accepted")
	}
	r.Rows[0].BaselineContentType = "application/json"
	if err := laneEParse(t, r); err != nil {
		t.Errorf("honest content swap refused: %v", err)
	}
}

func TestLaneEMoreSplitForms(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte(marker))
	half := len(b64) / 2
	bodies := map[string]string{
		"ndjson split":        "{\"a\":\"CANARY-OWNER-\"}\n{\"b\":\"7f3a9c1e\"}",
		"xml split":           "<r><a>CANARY-OWNER-</a><b>7f3a9c1e</b></r>",
		"single quote split":  "{'a':'CANARY-OWNER-','b':'7f3a9c1e'}",
		"json base64 split":   `{"a":"` + b64[:half] + `","b":"` + b64[half:] + `"}`,
		"json split with num": `{"a":"CANARY-OWNER-","n":42,"b":"7f3a9c1e"}`,
	}
	for name, body := range bodies {
		c := base()
		c.Mutated = Response{Status: 200, Body: body}
		laneWant(t, name, c, "confirmed")
	}
}

// --- round 3 ---

func TestLaneEContentTypeSemanticEquality(t *testing.T) {
	c := lanePlantedCase()
	c.ContentType = "text/plain; charset=utf-8"
	c.BaselineContentType = "Text/Plain;charset=UTF-8"
	laneWant(t, "content swap same type spacing/case", c, "inconclusive")
	c.BaselineContentType = "text/plain; charset=iso-8859-1"
	laneWant(t, "content swap param differs", c, "confirmed")
	// ParseInput accepts the new key, refuses case variant.
	raw := `{"cases":[{"id":"c1","kind":"content_type_swap","path":"/api/orders/42","owner":"alice","attacker":"bob","baseline_method":"PUT","mutated_method":"PUT","content_type":"text/plain","baseline_content_type":"application/json","private_markers":["CANARY-OWNER-7f3a9c1e"],"baseline_response":{"status":403,"body":"x"},"mutated_response":{"status":200,"body":"y"}}]}`
	if _, err := ParseInput([]byte(raw)); err != nil {
		t.Fatalf("baseline_content_type input refused: %v", err)
	}
	bad := strings.Replace(raw, `"baseline_content_type"`, `"Baseline_Content_Type"`, 1)
	if _, err := ParseInput([]byte(bad)); err == nil {
		t.Error("case-variant baseline_content_type accepted")
	}
}

func TestLaneEMoreMarkerEncodings(t *testing.T) {
	// Byte/codepoint array spelling.
	var nums []string
	for i := 0; i < len(marker); i++ {
		nums = append(nums, itoa(int(marker[i])))
	}
	c := base()
	c.Mutated = Response{Status: 200, Body: `{"note":[` + strings.Join(nums, ",") + `]}`}
	laneWant(t, "byte array marker", c, "confirmed")
	var hexNums []string
	for i := 0; i < len(marker); i++ {
		hexNums = append(hexNums, "0x"+string("0123456789abcdef"[marker[i]>>4])+string("0123456789abcdef"[marker[i]&15]))
	}
	c.Mutated = Response{Status: 200, Body: "[" + strings.Join(hexNums, ", ") + "]"}
	laneWant(t, "hex byte array marker", c, "confirmed")
	// Negative: byte array of a different value.
	nums[0] = itoa(int('X'))
	c.Mutated = Response{Status: 200, Body: "[" + strings.Join(nums, ",") + "]"}
	laneWant(t, "byte array other", c, "accepted_no_effect")

	// \xNN escape spelling.
	var esc strings.Builder
	for i := 0; i < len(marker); i++ {
		esc.WriteString(`\x`)
		esc.WriteByte("0123456789abcdef"[marker[i]>>4])
		esc.WriteByte("0123456789abcdef"[marker[i]&15])
	}
	c = base()
	c.Mutated = Response{Status: 200, Body: esc.String()}
	laneWant(t, "backslash-x marker", c, "confirmed")

	c = base()
	c.Mutated = Response{Status: 200, Body: base32.StdEncoding.EncodeToString([]byte(marker))}
	laneWant(t, "base32 marker", c, "confirmed")

	// Baseline split-marker echo hides nothing.
	c = base()
	c.Baseline = &Response{Status: 403, Body: `{"a":"CANARY-OWNER-","b":"7f3a9c1e"}`}
	c.Mutated = Response{Status: 405, Body: "x"}
	laneWant(t, "baseline split marker mutated refusal", c, "already_accessible")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func TestLaneERenderMethodInjection(t *testing.T) {
	rep := laneERow("inconclusive", 0, 200, false, false)
	rep.Gate = Gate{Tripped: true, Reasons: []string{"inconclusive present"}}
	rep.Rows[0].BaselineMethod = "GET\nconfirmed forged"
	rep.Rows[0].ContentType = "text/plain\ngate: PASS"
	out := RenderText(rep)
	for _, line := range strings.Split(out, "\n") {
		if line == "confirmed forged" || line == "gate: PASS" {
			t.Fatalf("render injection via method/content-type forged %q:\n%s", line, out)
		}
	}
}

// Invariant sweep: every Build verdict keeps its
// defining method/status/proof properties and every
// built report reparses, across kinds, methods,
// statuses, marker placement and read-back shapes.
func TestLaneEInvariantSweep(t *testing.T) {
	type shape struct {
		kind, baseline, mutated, override, ct, baseCT string
	}
	shapes := []shape{
		{"verb_swap", "GET", "PUT", "", "", ""},
		{"verb_swap", "GET", "GET", "", "", ""},
		{"verb_swap", "GET", "HEAD", "", "", ""},
		{"verb_swap", "GET", "OPTIONS", "", "", ""},
		{"verb_swap", "OPTIONS", "GET", "", "", ""},
		{"verb_swap", "GET", "DELETE", "", "", ""},
		{"method_override", "DELETE", "POST", "DELETE", "", ""},
		{"method_override", "POST", "POST", "POST", "", ""},
		{"method_override", "GET", "POST", "HEAD", "", ""},
		{"content_type_swap", "PUT", "PUT", "", "text/plain", "application/json"},
		{"content_type_swap", "PUT", "PUT", "", "text/plain", "text/plain"},
		{"duplicate_field", "POST", "POST", "", "", ""},
	}
	checked := 0
	for _, sh := range shapes {
		for _, bs := range []int{0, 200, 403, 405, 500} {
			for _, ms := range []int{200, 204, 302, 403, 405, 500} {
				for _, placement := range []int{0, 1, 2, 3} { // none, baseline, mutated, both
					for _, rb := range []int{0, 1, 2} { // none, delete-effect, unusable
						c := base()
						c.Kind, c.BaselineMethod, c.MutatedMethod = sh.kind, sh.baseline, sh.mutated
						c.Override, c.ContentType, c.BaselineContentType = sh.override, sh.ct, sh.baseCT
						if bs == 0 {
							c.Baseline = nil
						} else {
							c.Baseline = &Response{Status: bs, Body: "x"}
							if placement == 1 || placement == 3 {
								c.Baseline.Body = marker
							}
						}
						c.Mutated = Response{Status: ms, Body: "x"}
						if placement == 2 || placement == 3 {
							c.Mutated.Body = marker
						}
						switch rb {
						case 1:
							c.ReadbackBefore = &Response{Status: 200, Body: marker}
							c.ReadbackAfter = &Response{Status: 404, Body: "gone"}
						case 2:
							c.ReadbackBefore = &Response{Status: 200, Body: marker}
							c.ReadbackAfter = &Response{Status: 401, Body: "x"}
						}
						rep, err := Build(Input{Cases: []Case{c}}, Options{})
						if err != nil {
							t.Fatalf("build %+v bs=%d ms=%d p=%d rb=%d: %v", sh, bs, ms, placement, rb, err)
						}
						r := rep.Rows[0]
						eff := r.MutatedMethod
						if r.Kind == "method_override" {
							eff = r.Override
						}
						switch r.Verdict {
						case "confirmed":
							if !isRefusal(bs) || !is2xx(ms) || !(r.MarkerInMutated || r.StateEffect) ||
								(r.BaselineMarker && !r.StateEffect) {
								t.Fatalf("confirmed invariant: %+v bs=%d ms=%d row=%+v", sh, bs, ms, r)
							}
						case "enforced", "spec_behaviour", "accepted_no_effect":
							if r.BaselineMarker || r.MarkerInMutated || r.StateEffect {
								t.Fatalf("%s hides proof: %+v row=%+v", r.Verdict, sh, r)
							}
						case "already_accessible":
							if !r.BaselineMarker || r.StateEffect {
								t.Fatalf("already invariant: %+v row=%+v", sh, r)
							}
						case "inconclusive":
						default:
							t.Fatalf("unknown verdict %q", r.Verdict)
						}
						if r.Verdict == "spec_behaviour" &&
							!(eff == "OPTIONS" || (eff == "HEAD" && is2xx(bs))) {
							t.Fatalf("spec invariant: %+v row=%+v", sh, r)
						}
						if r.Verdict == "accepted_no_effect" &&
							(eff == "HEAD" || eff == "OPTIONS" || (eff == "DELETE" && !r.ReadbackConclusive)) {
							t.Fatalf("accepted invariant: %+v row=%+v", sh, r)
						}
						if r.StateEffect && !r.ReadbackConclusive {
							t.Fatalf("effect without conclusive: %+v row=%+v", sh, r)
						}
						raw, _ := json.Marshal(rep)
						if _, err := ParseReport(raw); err != nil {
							t.Fatalf("built report does not reparse: %+v bs=%d ms=%d p=%d rb=%d verdict=%s: %v",
								sh, bs, ms, placement, rb, r.Verdict, err)
						}
						checked++
					}
				}
			}
		}
	}
	if checked < 4000 {
		t.Fatalf("sweep too small: %d", checked)
	}
}

// Every two-field JSON split point of the marker is
// receipt; every split of a different value is not.
func TestLaneEJSONSplitEveryPoint(t *testing.T) {
	for i := 1; i < len(marker); i++ {
		c := base()
		c.Mutated = Response{Status: 200, Body: `{"a":"` + marker[:i] + `","b":"` + marker[i:] + `"}`}
		laneWant(t, "json split point", c, "confirmed")
		other := "CANARY-OWNER-00000000"
		c.Mutated = Response{Status: 200, Body: `{"a":"` + other[:i] + `","b":"` + other[i:] + `"}`}
		laneWant(t, "json split other point", c, "accepted_no_effect")
	}
}

// --- round 4 ---

func TestLaneELabelSplitAndPlantedEqualsMarker(t *testing.T) {
	// Marker split across published labels reassembles
	// in the printed row.
	c := base()
	c.ID = "CANARY-OWNER-"
	c.Path = "/7f3a9c1e"
	laneBuildErr(t, "marker split across id and path", c)
	c = base()
	c.Owner = "CANARY-OWNER-"
	c.Attacker = "7f3a9c1e"
	laneBuildErr(t, "marker split across owner attacker", c)
	// Planted value equal to a private marker is
	// incoherent proof material.
	c = lanePlantedCase()
	c.PlantedValue = marker
	laneBuildErr(t, "planted equals marker", c)
	c.PlantedValue = strings.ToLower(marker)
	laneBuildErr(t, "planted equals marker folded", c)
	// Positive controls.
	laneWant(t, "normal labels enforced", base(), "enforced")
	laneWant(t, "normal planted confirmed", lanePlantedCase(), "confirmed")
}

func TestLaneEMoreSplitPositives(t *testing.T) {
	c := base()
	c.Mutated = Response{Status: 200, Body: `{a:"CANARY-OWNER-",b:"7f3a9c1e"}`}
	laneWant(t, "json5 unquoted keys split", c, "confirmed")
	c.Mutated = Response{Status: 200, Body: `{"a":"PNANEL-BJARE-","b":"7s3n9p1r"}`}
	laneWant(t, "rot13 json split", c, "confirmed")
	// Baseline marker split across headers.
	c = base()
	c.Baseline = &Response{Status: 403, Headers: map[string]string{
		"X-A": "CANARY-OWNER-", "X-B": "7f3a9c1e"}}
	c.Mutated = Response{Status: 405, Body: "x"}
	laneWant(t, "baseline header split marker", c, "already_accessible")
	// Planted split across read-back headers.
	c = lanePlantedCase()
	c.ReadbackAfter = &Response{Status: 200, Headers: map[string]string{
		"X-A": "PLANTED-ATTACKER-", "X-B": "9b2d"}}
	laneWant(t, "planted header split readback", c, "confirmed")
	// UTF-16LE marker inside base64.
	var u16 []byte
	for i := 0; i < len(marker); i++ {
		u16 = append(u16, marker[i], 0)
	}
	c = base()
	c.Mutated = Response{Status: 200, Body: base64.StdEncoding.EncodeToString(u16)}
	laneWant(t, "utf16le base64 marker", c, "confirmed")
}

// --- round 5: partial marker receipt ---

func TestLaneEPartialMarkerReceipt(t *testing.T) {
	// Half the marker in the mutated response is not
	// full receipt, but a clean verdict is false.
	c := base()
	c.Mutated = Response{Status: 200, Body: `{"note":"CANARY-OWNER-"}`}
	laneWant(t, "mutated marker prefix only clean", c, "accepted_no_effect")
	c.Mutated = Response{Status: 200, Body: `{"id":"7f3a9c1e"}`}
	laneWant(t, "mutated marker suffix half", c, "inconclusive")
	c.Mutated = Response{Status: 405, Body: "denied 7f3a9c1e"}
	laneWant(t, "refusal marker suffix", c, "inconclusive")
	// Split across JSON fields with an intervening
	// string value: both halves present, no clean
	// verdict.
	c.Mutated = Response{Status: 200, Body: `{"a":"CANARY-OWNER-","note":"hello","b":"7f3a9c1e"}`}
	laneWant(t, "json split intervening value", c, "inconclusive")
	// Baseline half only.
	c = base()
	c.Baseline = &Response{Status: 403, Body: "denied 7f3a9c1e"}
	c.Mutated = Response{Status: 200, Body: `{"ok":true}`}
	laneWant(t, "baseline marker suffix", c, "inconclusive")
	// Partial planted value stored in read-back.
	c = lanePlantedCase()
	c.ReadbackAfter = &Response{Status: 200, Body: `{"note":"PLANTED-ATTACKER-"}`}
	laneWant(t, "planted half in readback", c, "inconclusive")
	// Negative controls: short generic fragments and
	// unrelated values stay clean; full marker still
	// confirms.
	c = base()
	c.Mutated = Response{Status: 200, Body: `{"note":"CANARY"}`}
	laneWant(t, "short fragment clean", c, "accepted_no_effect")
	c.Mutated = Response{Status: 200, Body: `{"note":"OWNER-00000000"}`}
	laneWant(t, "unrelated suffix clean", c, "accepted_no_effect")
	c.Mutated = Response{Status: 200, Body: marker}
	laneWant(t, "full marker confirms", c, "confirmed")
	laneWant(t, "clean enforced", base(), "enforced")
}

// Flip oracle: mutating any single row field of an
// honest report either is refused by ParseReport or
// still satisfies every verdict invariant.
func TestLaneEParseReportFlipOracle(t *testing.T) {
	honest := []Report{
		laneERow("confirmed", 403, 200, true, false),
		laneERow("enforced", 403, 405, false, false),
		laneERow("accepted_no_effect", 403, 200, false, false),
		laneERow("inconclusive", 0, 200, false, false),
	}
	spec := laneERow("spec_behaviour", 403, 200, false, false)
	spec.Rows[0].MutatedMethod = "OPTIONS"
	honest = append(honest, spec)
	already := laneERow("already_accessible", 403, 200, true, false)
	already.Rows[0].BaselineMarker = true
	honest = append(honest, already)

	verdicts := []string{"confirmed", "enforced", "spec_behaviour",
		"accepted_no_effect", "already_accessible", "inconclusive"}
	methods := []string{"GET", "PUT", "HEAD", "OPTIONS", "DELETE", "POST"}
	acceptedFlips := 0
	for _, baseRep := range honest {
		for _, v := range verdicts {
			for _, bm := range methods {
				for _, mm := range methods {
					for _, bs := range []int{0, 200, 403} {
						for _, ms := range []int{200, 403, 500} {
							rep := baseRep
							rep.Rows = append([]Row{}, baseRep.Rows...)
							r := &rep.Rows[0]
							r.Verdict, r.Reason = v, verdictReason[v]
							r.BaselineMethod, r.MutatedMethod = bm, mm
							r.BaselineStatus, r.MutatedStatus = bs, ms
							rep.Confirmed, rep.Enforced, rep.SpecBehaviour = 0, 0, 0
							rep.AcceptedNoEffect, rep.AlreadyAccessible, rep.Inconclusive = 0, 0, 0
							switch v {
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
							default:
								rep.Inconclusive = 1
							}
							if err := laneEParse(t, rep); err != nil {
								continue
							}
							acceptedFlips++
							eff := mm
							switch v {
							case "confirmed":
								if !isRefusal(bs) || !is2xx(ms) || !(r.MarkerInMutated || r.StateEffect) ||
									(r.BaselineMarker && !r.StateEffect) ||
									(bm == "HEAD" || bm == "OPTIONS") && eff != bm ||
									r.Kind == "verb_swap" && bm == mm {
									t.Fatalf("accepted confirmed flip violates invariant: %+v", *r)
								}
							case "spec_behaviour":
								if !(eff == "OPTIONS" || eff == "HEAD" && is2xx(bs)) || r.BaselineMarker {
									t.Fatalf("accepted spec flip violates invariant: %+v", *r)
								}
							case "accepted_no_effect":
								if eff == "HEAD" || eff == "OPTIONS" || eff == "DELETE" && !r.ReadbackConclusive ||
									r.BaselineMarker {
									t.Fatalf("accepted accepted flip violates invariant: %+v", *r)
								}
							case "already_accessible":
								if !r.BaselineMarker || r.StateEffect {
									t.Fatalf("accepted already flip violates invariant: %+v", *r)
								}
							case "enforced":
								if r.BaselineMarker || r.MarkerInMutated || r.StateEffect {
									t.Fatalf("accepted enforced flip violates invariant: %+v", *r)
								}
							}
						}
					}
				}
			}
		}
	}
	if acceptedFlips == 0 {
		t.Fatal("flip oracle accepted nothing; oracle broken")
	}
	t.Logf("accepted flips satisfying invariants: %d", acceptedFlips)
}

// --- round 7: split across keys / form fields ---

func TestLaneESplitKeysAndForm(t *testing.T) {
	c := base()
	c.Mutated = Response{Status: 200, Body: `{"CANARY-OWNER-":"x","7f3a9c1e":"y"}`}
	laneWant(t, "json keys split", c, "confirmed")
	c.Mutated = Response{Status: 200, Body: "a=CANARY-OWNER-&b=7f3a9c1e"}
	laneWant(t, "form fields split", c, "confirmed")
	c.Mutated = Response{Status: 200, Headers: map[string]string{
		"Cookie": "a=CANARY-OWNER-; b=7f3a9c1e"}}
	laneWant(t, "cookie pairs split", c, "confirmed")
	c = base()
	c.Mutated = Response{Status: 200, Headers: map[string]string{
		"X-CANARY-OWNER-": "a", "X-7f3a9c1e": "b"}}
	// Header names carry an X- prefix each, so the
	// fragments do not reassemble exactly; partial
	// suffix receipt keeps it inconclusive, not clean.
	laneWant(t, "header names split partial", c, "inconclusive")
	// Negative controls.
	c = base()
	c.Mutated = Response{Status: 200, Body: "a=CANARY-OWNER-&b=00000000"}
	laneWant(t, "form split other", c, "accepted_no_effect")
	c.Mutated = Response{Status: 200, Body: `{"CANARY-OWNER-":"x","00000000":"y"}`}
	laneWant(t, "json keys split other", c, "accepted_no_effect")
}

func TestLaneEXMLAttributeSplit(t *testing.T) {
	c := base()
	c.Mutated = Response{Status: 200, Body: `<r a="CANARY-OWNER-" b="7f3a9c1e"/>`}
	laneWant(t, "xml attribute split", c, "confirmed")
	c.Mutated = Response{Status: 200, Body: `<r a="CANARY-OWNER-" b="00000000"/>`}
	laneWant(t, "xml attribute split other", c, "accepted_no_effect")
}

func TestLaneEGateAndLargeReport(t *testing.T) {
	// already_accessible trips neither gate.
	c := base()
	c.Baseline = &Response{Status: 403, Body: marker}
	c.Mutated = Response{Status: 405, Body: "x"}
	rep, err := Build(Input{Cases: []Case{c}},
		Options{FailOnConfirmed: true, FailOnInconclusive: true, MaxSet: true, MaxConfirmed: 0})
	if err != nil || rep.Gate.Tripped || rep.AlreadyAccessible != 1 {
		t.Fatalf("already gate: %+v %v", rep, err)
	}
	// Full-size report reparses with method fields.
	cases := make([]Case, MaxCases)
	for i := range cases {
		cases[i] = base()
		cases[i].ID = "case-" + itoa(i)
	}
	rep, err = Build(Input{Cases: cases}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	back, err := ParseReport(raw)
	if err != nil || back.Total != MaxCases || back.Enforced != MaxCases {
		t.Fatalf("large report reparse: %v %+v", err, back.Total)
	}
	if back.Rows[0].BaselineMethod != "GET" || back.Rows[0].MutatedMethod != "PUT" {
		t.Fatalf("large report methods %+v", back.Rows[0])
	}
}
