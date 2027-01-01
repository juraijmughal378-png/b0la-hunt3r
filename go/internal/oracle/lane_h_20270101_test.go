package oracle

// Lane H 2027-01-01: verb/content-type/marker-proof
// adjacency to wave-1 lane D (methodoverride /
// contenttypeguard / soft200 / fptriage). Two holes:
//
//  1. JudgeWrite trusted the caller-supplied Method and
//     never bound it to the recorded write exchange: a
//     claimed DELETE over a recorded GET/PUT/HEAD replay
//     CONFIRMED object_delete. Identity binding already
//     rejects relabelled records (wave3 lane A); the verb
//     was the same hole one field over.
//  2. soft200/fptriage learned base32 and UTF-16 marker
//     spellings (lane D), but the deterministic judge
//     still missed both: a base32/UTF-16 canary or
//     private value judged NOT_CONFIRMED ("enforced")
//     while the triage layer called the same body a
//     bypass. False-clean in the one package allowed to
//     declare enforcement.

import (
	"encoding/base32"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func laneHWrite(t *testing.T, claimed string, ex models.Exchange) Decision {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	post := snap(404, `{"error":"not found"}`, marker)
	if ex.Status == 0 {
		ex.Status = 200
	}
	ex.IdentityLabel = "bob"
	return JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: claimed,
		Pre: pre, Post: post,
		Write: replay.Result{AccessedAs: "bob", Exchange: ex},
	})
}

func TestLaneHWriteVerbMustMatchRecordedExchange(t *testing.T) {
	for _, recorded := range []string{"GET", "PUT", "POST", "PATCH", "HEAD", "OPTIONS", "PURGE", "QUERY"} {
		d := laneHWrite(t, "DELETE", models.Exchange{Method: recorded})
		if d.Verdict == Confirmed {
			t.Errorf("claimed DELETE, recorded %s: CONFIRMED %s (%s), want inconclusive verb mismatch",
				recorded, d.Class, d.Reason)
		}
		if d.Verdict != Inconclusive {
			t.Errorf("claimed DELETE, recorded %s: verdict %s, want INCONCLUSIVE", recorded, d.Verdict)
		}
	}
	// The mismatch cuts both ways: a recorded DELETE does
	// not prove a claimed PATCH either.
	if d := laneHWrite(t, "PATCH", models.Exchange{Method: "DELETE"}); d.Verdict != Inconclusive {
		t.Errorf("claimed PATCH, recorded DELETE: %+v, want INCONCLUSIVE", d)
	}
	// A control-spelled verb is not the verb, and the raw
	// control bytes must not ride into the reason.
	d := laneHWrite(t, "DELETE", models.Exchange{Method: "DEL\x1bETE"})
	if d.Verdict != Inconclusive || strings.Contains(d.Reason, "\x1b") {
		t.Errorf("control-spelled recorded verb: %+v", d)
	}
}

func TestLaneHWriteVerbPositiveControls(t *testing.T) {
	for _, recorded := range []string{"DELETE", "delete", " DELETE "} {
		if d := laneHWrite(t, "DELETE", models.Exchange{Method: recorded}); d.Verdict != Confirmed || d.Class != ClassObjectDelete {
			t.Errorf("recorded %q: %+v, want CONFIRMED object_delete", recorded, d)
		}
	}
	// Legacy records with no recorded method keep judging
	// on the claimed method (existing callers/tests).
	if d := laneHWrite(t, "DELETE", models.Exchange{}); d.Verdict != Confirmed {
		t.Errorf("no recorded method: %+v, want CONFIRMED", d)
	}
	// Method tunnels that name the claimed verb are the
	// claimed verb in effect.
	tunnels := map[string]models.Exchange{
		"override header": {Method: "POST", RequestHeaders: []models.HeaderRecord{
			{Name: "X-HTTP-Method-Override", Value: "DELETE", Present: true}}},
		"query _method": {Method: "GET", URL: "https://x.test/notes/1?_method=DELETE"},
		"form _method":  {Method: "POST", RequestBody: "_method=DELETE&x=1"},
		"json _method":  {Method: "POST", RequestBody: `{"_method":"DELETE"}`},
	}
	for name, ex := range tunnels {
		if d := laneHWrite(t, "DELETE", ex); d.Verdict != Confirmed || d.Class != ClassObjectDelete {
			t.Errorf("tunnel %s: %+v, want CONFIRMED object_delete", name, d)
		}
	}
	// A tunnel naming a different verb does not bind.
	if d := laneHWrite(t, "DELETE", models.Exchange{Method: "GET", URL: "https://x.test/notes/1?_method=PUT"}); d.Verdict != Inconclusive {
		t.Errorf("tunnel to PUT claimed as DELETE: %+v, want INCONCLUSIVE", d)
	}
	if d := laneHWrite(t, "PATCH", models.Exchange{Method: "GET", URL: "https://x.test/notes/1?_method=DELETE"}); d.Verdict != Inconclusive {
		t.Errorf("tunnel to DELETE claimed as PATCH: %+v, want INCONCLUSIVE", d)
	}
}

func laneHUTF16(s string, bigEndian bool) string {
	b := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); i++ {
		if bigEndian {
			b = append(b, 0, s[i])
		} else {
			b = append(b, s[i], 0)
		}
	}
	return string(b)
}

func laneHJudge(body string, reg *canary.Registry, mutate func(*Input)) Decision {
	in := Input{
		OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: replay.Result{AccessedAs: "bob", Exchange: models.Exchange{
			Method: "GET", Status: 200, IdentityLabel: "bob", ResponseBody: body}},
	}
	if mutate != nil {
		mutate(&in)
	}
	return Judge(in)
}

func TestLaneHBase32AndUTF16MarkerProof(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	forms := map[string]string{
		"base32":       base32.StdEncoding.EncodeToString([]byte(marker)),
		"base32 hex":   base32.HexEncoding.EncodeToString([]byte(marker)),
		"base32 nopad": base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(marker)),
		"base32 lower": strings.ToLower(base32.StdEncoding.EncodeToString([]byte(marker))),
		"utf16le body": laneHUTF16(`{"note":"`+marker+`"}`, false),
		"utf16be body": laneHUTF16(`{"note":"`+marker+`"}`, true),
		"utf16 marker": `{"note":"` + laneHUTF16(marker, false) + `"}`,
		"utf16be mark": `{"note":"` + laneHUTF16(marker, true) + `"}`,
	}
	for name, form := range forms {
		body := form
		if !strings.HasPrefix(form, "{") && !strings.Contains(form, "\x00") {
			body = `{"note":"` + form + `"}`
		}
		if d := laneHJudge(body, reg, nil); d.Verdict != Confirmed || d.Rule != RuleCanaryMarker {
			t.Errorf("%s: %s %s (%s), want CONFIRMED canary_marker_match", name, d.Verdict, d.Rule, d.Reason)
		}
	}
	// A base32 rendering of somebody else's marker proves
	// nothing about alice.
	other, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	body := `{"note":"` + base32.StdEncoding.EncodeToString([]byte(other)) + `"}`
	if d := laneHJudge(body, reg, nil); d.Verdict == Confirmed {
		t.Errorf("unregistered marker base32: CONFIRMED (%s)", d.Reason)
	}
}

func TestLaneHBase32AndUTF16PrivateValueProof(t *testing.T) {
	pv := []PrivateValue{{Field: "email", Value: "alice.private@lab.example"}}
	forms := map[string]string{
		"base32": `{"email":"` + base32.StdEncoding.EncodeToString([]byte(pv[0].Value)) + `"}`,
		"utf16":  laneHUTF16(`{"email":"alice.private@lab.example"}`, false),
	}
	for name, body := range forms {
		d := laneHJudge(body, nil, func(in *Input) { in.PrivateValues = pv })
		if d.Verdict != Confirmed || d.Rule != RulePrivateValue {
			t.Errorf("private value %s: %s %s (%s), want CONFIRMED owner_private_value_match",
				name, d.Verdict, d.Rule, d.Reason)
		}
	}
}

func TestLaneHEncodedProofControlsStillDowngrade(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	raw := `{"note":"` + marker + `"}`
	b32 := `{"note":"` + base32.StdEncoding.EncodeToString([]byte(marker)) + `"}`
	utf16 := laneHUTF16(raw, false)

	// Reflected: negative control echoes the marker in an
	// encoded spelling — the raw replay must not confirm.
	if d := laneHJudge(raw, reg, func(in *Input) { in.NegativeControlBody = b32 }); d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Errorf("base32 negative control: %+v, want INCONCLUSIVE reflected_input", d)
	}
	if d := laneHJudge(raw, reg, func(in *Input) { in.NegativeControlBody = utf16 }); d.Verdict != Inconclusive || d.Rule != RuleReflectedInput {
		t.Errorf("utf16 negative control: %+v, want INCONCLUSIVE reflected_input", d)
	}
	// Public: unauthenticated body carries it encoded.
	if d := laneHJudge(raw, reg, func(in *Input) { in.UnauthenticatedBody = b32 }); d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
		t.Errorf("base32 unauthenticated: %+v, want INCONCLUSIVE public_access", d)
	}
	// Shared: bob's baseline carries it encoded.
	if d := laneHJudge(raw, reg, func(in *Input) { in.BaselineBodies = []string{utf16} }); d.Verdict != Inconclusive || d.Rule != RuleSharedBaseline {
		t.Errorf("utf16 baseline: %+v, want INCONCLUSIVE shared_baseline", d)
	}
	// Encoded replay, clean controls: still confirms
	// (positive control that the downgrades above are
	// about the controls, not the spelling).
	if d := laneHJudge(b32, reg, func(in *Input) {
		in.NegativeControlBody = `{"error":"nope"}`
		in.UnauthenticatedBody = `{"error":"login"}`
		in.BaselineBodies = []string{`{"note":"bob own"}`}
	}); d.Verdict != Confirmed {
		t.Errorf("base32 replay clean controls: %+v, want CONFIRMED", d)
	}
}

func TestLaneHSnapshotSeesEncodedMarker(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"base32": `{"body":"` + base32.StdEncoding.EncodeToString([]byte(marker)) + `"}`,
		"utf16":  laneHUTF16(`{"body":"`+marker+`"}`, false),
	} {
		if s := snap(200, body, marker); !s.MarkerPresent {
			t.Errorf("snapshot %s: MarkerPresent=false, want true", name)
		}
	}
}

func TestLaneHConflictingTunnelsDoNotBind(t *testing.T) {
	// Two carriers naming different verbs: which one the
	// server honoured is unknowable offline, so neither
	// binds the claim.
	d := laneHWrite(t, "DELETE", models.Exchange{Method: "POST",
		URL: "https://x.test/notes/1?_method=PUT",
		RequestHeaders: []models.HeaderRecord{
			{Name: "X-HTTP-Method-Override", Value: "DELETE", Present: true}}})
	if d.Verdict != Inconclusive {
		t.Errorf("conflicting tunnels: %+v, want INCONCLUSIVE", d)
	}
	// Multipart carrier naming the claimed verb binds.
	d = laneHWrite(t, "DELETE", models.Exchange{Method: "POST",
		RequestBody: "--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--b--\r\n"})
	if d.Verdict != Confirmed {
		t.Errorf("multipart tunnel: %+v, want CONFIRMED", d)
	}
}

func TestLaneHBoundMethodMustFitClass(t *testing.T) {
	mk := func(class Class, rule string) Decision {
		return Decision{Verdict: Confirmed, Class: class, Rule: rule,
			OwnerLabel: "alice", AccessedAs: "bob",
			MarkerHash: strings.Repeat("a", 64)}
	}
	for _, tc := range []struct {
		class  Class
		rule   string
		method string
	}{
		{ClassObjectDelete, RuleStateDeleted, "GET"},
		{ClassObjectWrite, RuleStateAltered, "HEAD"},
		{ClassStateTransition, RuleStateAltered, "OPTIONS"},
		{ClassObjectDelete, RuleStateDeleted, "QUERY"},
	} {
		run := BoundRun{Decision: mk(tc.class, tc.rule),
			ObjectURL: "https://x.test/notes/42", Method: tc.method}
		if out := ConfirmTwiceBound(run, run); out.Decision.Reportable {
			t.Errorf("class %s bound to safe method %s reportable: %+v",
				tc.class, tc.method, out.Decision)
		}
	}
	// Positive controls: state-changing bound methods,
	// and a read class (any verb's response can leak).
	for _, tc := range []struct {
		class  Class
		rule   string
		method string
	}{
		{ClassObjectDelete, RuleStateDeleted, "DELETE"},
		{ClassObjectWrite, RuleStateAltered, "PATCH"},
		{ClassObjectRead, RuleCanaryMarker, "GET"},
	} {
		run := BoundRun{Decision: mk(tc.class, tc.rule),
			ObjectURL: "https://x.test/notes/42", Method: tc.method,
			RequestBodyHash: RequestBodyHash("{}")}
		if out := ConfirmTwiceBound(run, run); !out.Decision.Reportable {
			t.Errorf("class %s bound to %s not reportable: %+v",
				tc.class, tc.method, out.Decision)
		}
	}
}

func TestLaneHWrappedEncodedMarkerProof(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	b32 := base32.StdEncoding.EncodeToString([]byte(marker))
	wrapped := b32[:24] + "\n" + b32[24:48] + "\r\n" + b32[48:]
	if d := laneHJudge(`{"note":"`+wrapped+`"}`, reg, nil); d.Verdict != Confirmed {
		t.Errorf("wrapped base32 marker: %+v, want CONFIRMED", d)
	}
	// Halves separated by other content are not a wrapped
	// encoding and must not join into proof.
	split := `{"a":"` + b32[:24] + `","b":"unrelated","c":"` + b32[24:] + `"}`
	if d := laneHJudge(split, reg, nil); d.Verdict == Confirmed {
		t.Errorf("split base32 halves confirmed: %+v", d)
	}
	// Glued into a longer token is a different value.
	if d := laneHJudge(`{"note":"x`+b32+`y"}`, reg, nil); d.Verdict == Confirmed {
		t.Errorf("glued base32 confirmed: %+v", d)
	}
}

func TestLaneHWrappedPrivateValueProof(t *testing.T) {
	pv := []PrivateValue{{Field: "email", Value: "alice.private@lab.example"}}
	b32 := base32.StdEncoding.EncodeToString([]byte(pv[0].Value))
	wrapped := b32[:16] + "\n" + b32[16:]
	d := laneHJudge(`{"email":"`+wrapped+`"}`, nil,
		func(in *Input) { in.PrivateValues = pv })
	if d.Verdict != Confirmed || d.Rule != RulePrivateValue {
		t.Errorf("wrapped base32 private value: %+v, want CONFIRMED", d)
	}
	split := `{"a":"` + b32[:16] + `","b":"unrelated","c":"` + b32[16:] + `"}`
	d = laneHJudge(split, nil, func(in *Input) { in.PrivateValues = pv })
	if d.Verdict == Confirmed {
		t.Errorf("split private-value halves confirmed: %+v", d)
	}
}

func TestLaneHHeaderOnlyMarkerNotFalseClean(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	in := Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: replay.Result{AccessedAs: "bob", Exchange: models.Exchange{
			Method: "GET", Status: 403, IdentityLabel: "bob",
			ResponseBody: `{"error":"forbidden"}`,
			ResponseHeaders: []models.HeaderRecord{
				{Name: "location", Present: true, Value: "/notes/" + marker},
			}}}}
	d := Judge(in)
	if d.Verdict == NotConfirmed {
		t.Errorf("marker in response header judged NOT_CONFIRMED (false-clean): %+v", d)
	}
	if d.Verdict != Inconclusive {
		t.Errorf("header-only marker: %+v, want INCONCLUSIVE (controls are body-only)", d)
	}
	// Positive control: clean header, refused body stays
	// NOT_CONFIRMED.
	in.Replay.Exchange.ResponseHeaders[0].Value = "/notes/42"
	if d := Judge(in); d.Verdict != NotConfirmed {
		t.Errorf("clean header refusal: %+v, want NOT_CONFIRMED", d)
	}
}

func TestLaneHCharsetSwitchIsNotAlteration(t *testing.T) {
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	body := `{"id":"obj-1","body":"` + marker + `"}`
	utf8Snap := snap(200, body, marker)
	utf16Snap := snap(200, laneHUTF16(body, false), marker)
	if utf8Snap.ContentHash != utf16Snap.ContentHash {
		t.Errorf("same object UTF-8 vs UTF-16 hash differs: %s vs %s",
			utf8Snap.ContentHash, utf16Snap.ContentHash)
	}
	for name, pair := range map[string][2]Snapshot{
		"utf8->utf16": {utf8Snap, utf16Snap},
		"utf16->utf8": {utf16Snap, utf8Snap},
	} {
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob",
			Method: "PATCH", Pre: pair[0], Post: pair[1],
			Write: replay.Result{AccessedAs: "bob", Exchange: models.Exchange{
				Method: "PATCH", Status: 200, IdentityLabel: "bob"}}})
		if d.Verdict == Confirmed {
			t.Errorf("%s same content CONFIRMED: %+v", name, d)
		}
	}
}

func TestLaneHUTF16PublicObjectDowngrades(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	body := laneHUTF16(`{"note":"`+marker+`","visibility":"public"}`, false)
	if d := laneHJudge(body, reg, nil); d.Verdict != Inconclusive || d.Rule != RulePublicAccess {
		t.Errorf("utf16 public object: %+v, want INCONCLUSIVE public_access", d)
	}
}

func TestLaneHGraphQLQueryCannotProveDelete(t *testing.T) {
	mk := func(class Class, rule string) Decision {
		return Decision{Verdict: Confirmed, Class: class, Rule: rule,
			OwnerLabel: "alice", AccessedAs: "bob",
			MarkerHash: strings.Repeat("a", 64)}
	}
	query := GraphQLBoundRun{
		Decision:    mk(ClassObjectDelete, RuleStateDeleted),
		EndpointURL: "https://x.test/graphql",
		RequestBody: `{"query":"query { note(id: 42) { body } }"}`,
	}
	if out := ConfirmTwiceGraphQL(query, query); out.Decision.Reportable {
		t.Errorf("delete class bound to GraphQL query reportable: %+v", out.Decision)
	}
	mutation := query
	mutation.RequestBody = `{"query":"mutation { deleteNote(id: 42) { ok } }"}`
	if out := ConfirmTwiceGraphQL(mutation, mutation); !out.Decision.Reportable {
		t.Errorf("delete class bound to GraphQL mutation not reportable: %+v", out.Decision)
	}
	// Read class over a query stays reportable.
	read := query
	read.Decision = mk(ClassObjectRead, RuleCanaryMarker)
	if out := ConfirmTwiceGraphQL(read, read); !out.Decision.Reportable {
		t.Errorf("read class bound to GraphQL query not reportable: %+v", out.Decision)
	}
}
