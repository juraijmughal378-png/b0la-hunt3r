package oracle

// Reviewer wave 2A (2026-12-22): false-CONFIRMED audit of
// Judge / JudgeWrite / markerless delete / reportability
// gates. Each test names a path that previously confirmed
// (or minted a reportable finding) without proof.

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func wave2aResult(status int, body string) replay.Result {
	return replay.Result{
		OwnerLabel: "alice", AccessedAs: "bob",
		Exchange: models.Exchange{
			// The replayed exchange is tagged with the
			// presenting identity (replay engine sets
			// IdentityLabel to as.Label); the owner is
			// Result.OwnerLabel above. This fixture
			// previously tagged it "alice", which Judge
			// now refuses as an identity-binding
			// mismatch (wave3 lane A).
			IdentityLabel: "bob", Method: "GET",
			URL: "http://x.test/notes/note-1", Status: status,
			ResponseBody: body,
		},
	}
}

// A status outside the HTTP range is not a response: a
// marker in a fabricated/partial record proves nothing.
func TestWave2aJudgeInvalidStatusNeverConfirms(t *testing.T) {
	reg := canary.NewRegistry()
	c, err := reg.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []int{-1, 0, 99, 600, 999} {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			Replay: wave2aResult(status, `{"body":"`+c.Marker+`"}`)})
		if d.Verdict == Confirmed {
			t.Errorf("canary status %d confirmed: %+v", status, d)
		}
		d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
			Replay:        wave2aResult(status, `{"email":"alice@lab.local"}`)})
		if d.Verdict == Confirmed {
			t.Errorf("private-value status %d confirmed: %+v", status, d)
		}
	}
}

// The replay record says who actually presented: if that
// is not the accessed-as identity the verdict is about,
// the label in Input cannot manufacture a cross-identity
// proof (e.g. the owner's own response relabelled bob).
func TestWave2aJudgeAccessedAsMismatchNeverConfirms(t *testing.T) {
	reg := canary.NewRegistry()
	c, err := reg.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	res := wave2aResult(200, `{"body":"`+c.Marker+`"}`)
	res.AccessedAs = "alice"
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg, Replay: res})
	if d.Verdict == Confirmed {
		t.Fatalf("owner-presented replay relabelled bob confirmed: %+v", d)
	}
	// Control: matching accessed-as still confirms.
	res.AccessedAs = "BOB"
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg, Replay: res})
	if d.Verdict != Confirmed {
		t.Fatalf("matching accessed-as refused: %+v", d)
	}
}

// Reflection can ride a request header (Referer, custom
// echo headers), not only the URL/body.
func TestWave2aJudgeHeaderReflectionDowngrades(t *testing.T) {
	reg := canary.NewRegistry()
	c, err := reg.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	res := wave2aResult(200, `{"echo":"`+c.Marker+`"}`)
	res.Exchange.RequestHeaders = []models.HeaderRecord{
		{Name: "Referer", Value: "http://x.test/?q=" + c.Marker, Present: true},
	}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg, Replay: res})
	if d.Verdict == Confirmed {
		t.Fatalf("header-reflected marker confirmed: %+v", d)
	}
	res2 := wave2aResult(200, `{"email":"alice@lab.local"}`)
	res2.Exchange.RequestHeaders = []models.HeaderRecord{
		{Name: "X-Debug-Email", Value: "alice@lab.local", Present: true},
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "email", Value: "alice@lab.local"}},
		Replay:        res2})
	if d.Verdict == Confirmed {
		t.Fatalf("header-reflected private value confirmed: %+v", d)
	}
}

// Judge must apply the same distinctiveness bar as
// extraction: placeholder / periodic / low-entropy values,
// an unbound (fieldless) value, and a value embedding a
// canary marker (which would bypass the canary controls)
// are not owner-private proof.
func TestWave2aJudgeWeakPrivateValuesNeverConfirm(t *testing.T) {
	reg := canary.NewRegistry()
	c, err := reg.MintFor("alice")
	if err != nil {
		t.Fatal(err)
	}
	cases := []PrivateValue{
		{Field: "token", Value: "aaaaaaaa"},
		{Field: "token", Value: "12345678"},
		{Field: "token", Value: "abcabcabcabc"},
		{Field: "token", Value: "ababababab"},
		{Field: "token", Value: "aabbaabbcc"},
		{Field: "", Value: "alice-private-value"},
		{Field: "note", Value: c.Marker + "-extra"},
	}
	for _, pv := range cases {
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
			PrivateValues:  []PrivateValue{pv},
			BaselineBodies: []string{`{"body":"` + c.Marker + `"}`},
			Replay:         wave2aResult(200, `{"v":"`+pv.Value+`"}`)})
		if d.Verdict == Confirmed {
			t.Errorf("weak private value %+v confirmed: %+v", pv, d)
		}
	}
}

// ConfirmTwice binds the same finding: field, field path
// and a rule/class pair that can actually confirm must
// agree across runs.
func TestWave2aConfirmTwiceBinding(t *testing.T) {
	base := Decision{Verdict: Confirmed, Class: ClassObjectRead, Rule: RulePrivateValue,
		OwnerLabel: "alice", AccessedAs: "bob", Field: "email",
		MarkerHash: strings.Repeat("a", 64)}
	if d := ConfirmTwice(base, base); !d.Reportable {
		t.Fatalf("identical confirmations not reportable: %+v", d)
	}
	otherField := base
	otherField.Field = "username"
	if d := ConfirmTwice(base, otherField); d.Reportable {
		t.Errorf("different private field made reportable: %+v", d)
	}
	canaryBase := base
	canaryBase.Rule, canaryBase.Field, canaryBase.FieldPath = RuleCanaryMarker, "", "$.body"
	otherPath := canaryBase
	otherPath.FieldPath = "$.audit.echo"
	if d := ConfirmTwice(canaryBase, otherPath); d.Reportable {
		t.Errorf("different marker field path made reportable: %+v", d)
	}
	refusedRule := base
	refusedRule.Rule = RuleRefused
	if d := ConfirmTwice(refusedRule, refusedRule); d.Reportable {
		t.Errorf("refusal rule made reportable: %+v", d)
	}
	mismatched := base
	mismatched.Rule = RuleStateDeleted // delete rule, read class
	if d := ConfirmTwice(mismatched, mismatched); d.Reportable {
		t.Errorf("rule/class mismatch made reportable: %+v", d)
	}
	// Identity labels bind exactly: a case variant is a
	// different label spelling, not the same finding
	// (pinned by the 2026-12-19 write review).
	variant := base
	variant.OwnerLabel, variant.AccessedAs = "Alice", "BOB"
	if d := ConfirmTwice(base, variant); d.Reportable {
		t.Errorf("identity case variants bound as same finding: %+v", d)
	}
}

// The Finding gate re-checks rule/class consistency and
// proof binding; the Reportable flag alone mints nothing.
func TestWave2aFindingGateConsistency(t *testing.T) {
	bad := Decision{Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleRefused,
		OwnerLabel: "alice", AccessedAs: "bob", Reportable: true, Reproductions: 2,
		MarkerHash: strings.Repeat("a", 64)}
	if _, ok := bad.Finding("/notes/note-1"); ok {
		t.Error("Finding minted for refusal rule")
	}
	unbound := bad
	unbound.Rule, unbound.MarkerHash = RuleCanaryMarker, ""
	if _, ok := unbound.Finding("/notes/note-1"); ok {
		t.Error("Finding minted with no marker/field binding")
	}
	writeBad := Decision{Verdict: Confirmed, Class: ClassObjectDelete, Rule: RuleStateUnchanged,
		OwnerLabel: "alice", AccessedAs: "bob", Reportable: true, Reproductions: 2,
		MarkerHash: strings.Repeat("a", 64)}
	if _, ok := writeBad.WriteFinding("/notes/note-1"); ok {
		t.Error("WriteFinding minted for unchanged rule")
	}
	good := bad
	good.Rule = RuleCanaryMarker
	if _, ok := good.Finding("/notes/note-1"); !ok {
		t.Error("consistent bound decision refused a Finding")
	}
	if _, ok := good.Finding("  "); ok {
		t.Error("Finding minted with blank endpoint")
	}
}

// ClassifyCache: only a fresh run bound to the same
// finding excludes the cache. An unbound or self-access
// "confirmation" leaves the cache explanation standing.
func TestWave2aClassifyCacheRequiresBoundFresh(t *testing.T) {
	plain := Decision{Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleCanaryMarker,
		OwnerLabel: "alice", AccessedAs: "bob", Reportable: true, Reproductions: 2,
		MarkerHash: strings.Repeat("a", 64), FieldPath: "$.body"}
	for name, fresh := range map[string]Decision{
		"unbound":     {Verdict: Confirmed},
		"self-access": {Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleCanaryMarker, OwnerLabel: "alice", AccessedAs: "alice", MarkerHash: plain.MarkerHash},
		"other path":  {Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleCanaryMarker, OwnerLabel: "alice", AccessedAs: "bob", MarkerHash: plain.MarkerHash, FieldPath: "$.audit"},
		"no path":     {Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleCanaryMarker, OwnerLabel: "alice", AccessedAs: "bob", MarkerHash: plain.MarkerHash},
	} {
		out := ClassifyCache(plain, fresh)
		if out.Verdict == Confirmed || out.Reportable {
			t.Errorf("%s: ClassifyCache kept confirmation: %+v", name, out)
		}
	}
	if out := ClassifyCache(plain, plain); out.Verdict != Confirmed || !out.Reportable {
		t.Errorf("bound fresh confirmation downgraded: %+v", out)
	}
}

func wave2aSnap(status int, body, marker string) Snapshot {
	return SnapshotFrom(replay.Result{Exchange: models.Exchange{
		Status: status, ResponseBody: body}}, marker)
}

func wave2aWrite(method string, pre, post Snapshot, writeStatus int, writeBody string) Decision {
	return JudgeWrite(WriteInput{
		OwnerLabel: "alice", AccessedAs: "bob", Method: method,
		Pre: pre, Post: post,
		Write: replay.Result{AccessedAs: "bob", Exchange: models.Exchange{
			Status: writeStatus, ResponseBody: writeBody}},
	})
}

// JudgeWrite snapshot consistency: a baseline with a
// transport error, an empty body or no content hash, and
// a post-state whose existence contradicts its status or
// that carries no hash, cannot prove a change.
func TestWave2aJudgeWriteSnapshotConsistency(t *testing.T) {
	marker := "b0la-canary-" + strings.Repeat("a", 32)
	pre := wave2aSnap(200, `{"id":"note-1","body":"`+marker+`"}`, marker)
	gone := wave2aSnap(404, `{"error":"not found"}`, marker)
	altered := wave2aSnap(200, `{"id":"note-1","body":"changed"}`, marker)
	if d := wave2aWrite("DELETE", pre, gone, 204, ""); d.Verdict != Confirmed {
		t.Fatalf("control delete refused: %+v", d)
	}
	badPre := pre
	badPre.TransportErr = "connection reset"
	if d := wave2aWrite("DELETE", badPre, gone, 204, ""); d.Verdict == Confirmed {
		t.Errorf("transport-error pre-state confirmed: %+v", d)
	}
	badPre = pre
	badPre.BodyEmpty = true
	if d := wave2aWrite("DELETE", badPre, gone, 204, ""); d.Verdict == Confirmed {
		t.Errorf("empty-body pre-state confirmed: %+v", d)
	}
	badPre = pre
	badPre.ContentHash = ""
	if d := wave2aWrite("PUT", badPre, altered, 200, `{}`); d.Verdict == Confirmed {
		t.Errorf("hashless pre-state confirmed alteration: %+v", d)
	}
	badPost := altered
	badPost.ContentHash = ""
	if d := wave2aWrite("PUT", pre, badPost, 200, `{}`); d.Verdict == Confirmed {
		t.Errorf("hashless post-state confirmed alteration: %+v", d)
	}
	// Exists=true on a 404, Exists=false on a readable 200:
	// SnapshotFrom never produces these; they are not proof.
	badPost = gone
	badPost.Exists = true
	if d := wave2aWrite("DELETE", pre, badPost, 204, ""); d.Verdict == Confirmed {
		t.Errorf("exists-on-404 post-state confirmed: %+v", d)
	}
	badPost = wave2aSnap(200, `{"id":"note-1","body":"changed"}`, marker)
	badPost.Exists = false
	if d := wave2aWrite("PUT", pre, badPost, 200, `{}`); d.Verdict == Confirmed {
		t.Errorf("absent-on-200 post-state confirmed: %+v", d)
	}
	// Write leg presented by the owner, relabelled bob.
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
		Pre: pre, Post: gone,
		Write: replay.Result{AccessedAs: "alice", Exchange: models.Exchange{Status: 204}}})
	if d.Verdict == Confirmed {
		t.Errorf("owner-presented write confirmed: %+v", d)
	}
}

// A changed post-state beside a write response that was
// not cleanly accepted (206 partial, or refusal-shaped
// bodies in other spellings) is unattributed.
func TestWave2aJudgeWriteRefusalSpellings(t *testing.T) {
	marker := "b0la-canary-" + strings.Repeat("b", 32)
	pre := wave2aSnap(200, `{"id":"note-1","body":"`+marker+`"}`, marker)
	gone := wave2aSnap(404, `{"error":"not found"}`, marker)
	if d := wave2aWrite("DELETE", pre, gone, 206, ""); d.Verdict == Confirmed {
		t.Errorf("206 write confirmed delete: %+v", d)
	}
	for _, body := range []string{
		`{"errors":{"message":"forbidden"}}`,
		`{"errors":"forbidden"}`,
		`{"error":["forbidden"]}`,
		`{"success":"false"}`,
		`{"ok":"false"}`,
		`{"status":403,"message":"forbidden"}`,
		`{"code":403,"message":"forbidden"}`,
		`{"data":{"errors":{"message":"forbidden"}}}`,
	} {
		if d := wave2aWrite("DELETE", pre, gone, 200, body); d.Verdict == Confirmed {
			t.Errorf("refusal write body %s confirmed: %+v", body, d)
		}
	}
	// A soft-error owner post-state that echoes the object
	// id is still an error envelope, not an alteration.
	softPost := wave2aSnap(200, `{"id":"note-1","error":"session expired"}`, marker)
	if d := wave2aWrite("PUT", pre, softPost, 200, `{}`); d.Verdict == Confirmed {
		t.Errorf("soft-error post-state with id confirmed: %+v", d)
	}
}

// Timing/meta fields that move on every read must not
// hash as an alteration.
func TestWave2aCanonicalHashTimingFieldsVolatile(t *testing.T) {
	a := CanonicalHash(`{"id":"note-1","body":"x","response_time_ms":12,"processing_time":3,"elapsed_ms":9,"current_time":"2026-12-22T10:00:00Z","fetched_at":"2026-12-22T10:00:00Z"}`)
	b := CanonicalHash(`{"id":"note-1","body":"x","response_time_ms":99,"processing_time":8,"elapsed_ms":40,"current_time":"2026-12-22T10:01:00Z","fetched_at":"2026-12-22T10:01:00Z"}`)
	if a != b {
		t.Error("timing/meta fields changed the canonical hash")
	}
}

// Markerless delete: token counting must see through
// pretty-printed duplicates, token boundaries must not
// prefix-match longer values, bodies must be JSON, and
// CombineMarkerless must not report self-access or a
// non-delete class.
func TestWave2aMarkerlessHardening(t *testing.T) {
	in := MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":13,"BasketId":14`,
		PreStatus:    200, WriteStatus: 200, PostStatus: 200,
		PreBody:  `{"items":[{"BasketItem": {"id": 12, "BasketId": 14}},{"BasketItem": {"id": 12, "BasketId": 14}},{"BasketItem":{"id":13,"BasketId":14}}]}`,
		PostBody: `{"items":[{"BasketItem":{"id":13,"BasketId":14}}]}`,
	}
	if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
		t.Errorf("duplicated pretty-printed object token confirmed: %+v", d)
	}
	// Token ending in a number must not match a longer
	// decimal value in the post-state (object still there,
	// spelled 14.5): that is not a proven delete either way,
	// but tokenPresent must not claim the token survives.
	if TokenPresent(`{"BasketItem":{"id":12,"BasketId":14.5}}`, in.ObjectToken) {
		t.Error("token prefix-matched BasketId 14.5")
	}
	// Non-JSON bodies carrying the fragments prove nothing.
	in.PreBody = `<html>` + in.ObjectToken + `,` + in.ControlToken + `</html>`
	in.PostBody = `<html>` + in.ControlToken + `</html>`
	if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
		t.Errorf("non-JSON markerless bodies confirmed: %+v", d)
	}
	// 206 write is not a clean acceptance.
	in.PreBody = `{"items":[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":13,"BasketId":14}}]}`
	in.PostBody = `{"items":[{"BasketItem":{"id":13,"BasketId":14}}]}`
	in.WriteStatus = 206
	if d := JudgeMarkerlessDelete(in); d.Verdict == Confirmed {
		t.Errorf("206 markerless write confirmed: %+v", d)
	}
	self := Decision{Verdict: Confirmed, Class: ClassObjectDelete, Rule: RuleStateDeleted,
		OwnerLabel: "alice", AccessedAs: "ALICE"}
	if d := CombineMarkerless(self, self); d.Reportable {
		t.Errorf("markerless self-access made reportable: %+v", d)
	}
	readClass := Decision{Verdict: Confirmed, Class: ClassObjectRead, Rule: RuleStateDeleted,
		OwnerLabel: "alice", AccessedAs: "bob"}
	if d := CombineMarkerless(readClass, readClass); d.Reportable {
		t.Errorf("markerless read class made reportable: %+v", d)
	}
	good := readClass
	good.Class = ClassObjectDelete
	if d := CombineMarkerless(good, good); !d.Reportable {
		t.Errorf("identical markerless confirmations not reportable: %+v", d)
	}
	variant := good
	variant.OwnerLabel, variant.AccessedAs = "Alice", "BOB"
	if d := CombineMarkerless(good, variant); d.Reportable {
		t.Errorf("markerless identity variants bound as same finding: %+v", d)
	}
}
