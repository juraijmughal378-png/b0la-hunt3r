package normaudit

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func resp(body string) Response { return Response{Status: 200, Body: body} }

func baseCase() Case {
	return Case{
		ID: "c1", Method: "GET", Path: "/orders/101",
		Owner: "alice", Attacker: "bob",
		PrivatePaths:   []string{"$.note"},
		PrivateMarkers: []string{"alice-private-note-xyz"},
		OwnerResponse:  resp(`{"id":101,"note":"alice-private-note-xyz","csrfToken":"a1","ts":1,"viewer":"alice"}`),
		OwnerRepeats: []Response{
			resp(`{"id":101,"note":"alice-private-note-xyz","csrfToken":"a2","ts":2,"viewer":"alice"}`),
			resp(`{"id":101,"note":"alice-private-note-xyz","csrfToken":"a3","ts":3,"viewer":"alice"}`),
		},
		AttackerResp: resp(`{"id":101,"note":"redacted","csrfToken":"b1","ts":9,"viewer":"bob"}`),
	}
}

func buildOne(t *testing.T, c Case) Row {
	t.Helper()
	rep, err := Build(Input{Cases: []Case{c}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	return rep.Rows[0]
}

func TestSafeNormalisation(t *testing.T) {
	row := buildOne(t, baseCase())
	// note differs and is private but NOT stripped -> unexplained.
	if row.Verdict != "unexplained_difference" {
		t.Fatalf("verdict %s dangerous=%v risky=%v", row.Verdict, row.DangerousPaths, row.RiskyPaths)
	}
	if row.ExplainedSafe != 3 { // csrfToken, ts? ts not known-volatile but learned; viewer echo
		t.Fatalf("explained %d row=%+v", row.ExplainedSafe, row)
	}
}

func TestDangerousIgnorePrivate(t *testing.T) {
	c := baseCase()
	c.IgnorePaths = []string{"$.note"}
	row := buildOne(t, c)
	if row.Verdict != "dangerous_normalisation" {
		t.Fatalf("verdict %s", row.Verdict)
	}
}

func TestDangerousLearnedPrivate(t *testing.T) {
	c := baseCase()
	// Private note rotates between owner repeats: learned
	// variance would strip it.
	c.OwnerRepeats[0] = resp(`{"id":101,"note":"rotated-note-1","csrfToken":"a2","ts":2,"viewer":"alice"}`)
	c.OwnerRepeats[1] = resp(`{"id":101,"note":"rotated-note-2","csrfToken":"a3","ts":3,"viewer":"alice"}`)
	row := buildOne(t, c)
	if row.Verdict != "dangerous_normalisation" {
		t.Fatalf("verdict %s %+v", row.Verdict, row)
	}
}

func TestDangerousBroadRuleAndParentRule(t *testing.T) {
	c := baseCase()
	c.IgnorePaths = []string{"$.*"}
	if row := buildOne(t, c); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("broad verdict %s", row.Verdict)
	}
	c2 := baseCase()
	c2.OwnerResponse = resp(`{"order":{"note":"alice-private-note-xyz"}}`)
	c2.OwnerRepeats = nil
	c2.AttackerResp = resp(`{"order":{"note":"x"}}`)
	c2.PrivatePaths = []string{"$.order.note"}
	c2.IgnorePaths = []string{"$.order"}
	if row := buildOne(t, c2); row.Verdict != "dangerous_normalisation" {
		t.Fatalf("parent verdict %s %+v", row.Verdict, row)
	}
}

func TestRiskyIgnoreUnknownAndSingleRepeat(t *testing.T) {
	c := baseCase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","banner":"sale-a"}`)
	c.OwnerRepeats = nil
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","banner":"sale-b"}`)
	c.IgnorePaths = []string{"$.banner"}
	if row := buildOne(t, c); row.Verdict != "risky_normalisation" {
		t.Fatalf("ignore-unknown verdict %s %+v", row.Verdict, row)
	}
	c2 := baseCase()
	c2.OwnerResponse = resp(`{"note":"alice-private-note-xyz","banner":"sale-a"}`)
	c2.OwnerRepeats = []Response{resp(`{"note":"alice-private-note-xyz","banner":"sale-b"}`)}
	c2.AttackerResp = resp(`{"note":"alice-private-note-xyz","banner":"sale-c"}`)
	c2.IgnorePaths = nil
	if row := buildOne(t, c2); row.Verdict != "risky_normalisation" {
		t.Fatalf("single-repeat verdict %s %+v", row.Verdict, row)
	}
}

func TestSafeWhenOnlyVolatileDiffers(t *testing.T) {
	c := baseCase()
	c.AttackerResp = resp(`{"id":101,"note":"alice-private-note-xyz","csrfToken":"b1","ts":9,"viewer":"bob"}`)
	row := buildOne(t, c)
	if row.Verdict != "safe_normalisation" {
		t.Fatalf("verdict %s %+v", row.Verdict, row)
	}
	if row.SimilarityAfter != 100 {
		t.Fatalf("similarity after %v", row.SimilarityAfter)
	}
}

func TestMarkerBearingPathDangerousWithoutDeclaredPath(t *testing.T) {
	c := baseCase()
	c.PrivatePaths = nil
	c.IgnorePaths = []string{"$.note"}
	row := buildOne(t, c)
	if row.Verdict != "dangerous_normalisation" {
		t.Fatalf("verdict %s %+v", row.Verdict, row)
	}
}

func TestKnownVolatilePrivateSoundingNotStripped(t *testing.T) {
	// $.token is private-sounding: name alone must not
	// strip it even though token-ish names are volatile.
	if knownVolatileName("$.csrfToken") != true {
		t.Fatal("csrfToken should be known volatile")
	}
	c := baseCase()
	c.PrivatePaths = []string{"$.note"}
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","accessToken":"owner-tok-1"}`)
	c.OwnerRepeats = nil
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","accessToken":"atk-tok-2"}`)
	row := buildOne(t, c)
	if row.Verdict != "unexplained_difference" {
		t.Fatalf("verdict %s %+v", row.Verdict, row)
	}
}

func TestArrayWildcardIgnoreAndStale(t *testing.T) {
	c := baseCase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","items":[{"requestId":"r1"},{"requestId":"r2"}]}`)
	c.OwnerRepeats = nil
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","items":[{"requestId":"r9"},{"requestId":"r8"}]}`)
	c.IgnorePaths = []string{"$.items[*].requestId", "$.nope"}
	row := buildOne(t, c)
	if row.Verdict != "safe_normalisation" {
		t.Fatalf("verdict %s %+v", row.Verdict, row)
	}
	if len(row.StaleIgnoreRules) != 1 || row.StaleIgnoreRules[0] != "$.nope" {
		t.Fatalf("stale %v", row.StaleIgnoreRules)
	}
}

func TestInconclusiveNonJSONAndDuplicateKeys(t *testing.T) {
	c := baseCase()
	c.AttackerResp = resp(`<html>hi</html>`)
	if row := buildOne(t, c); row.Verdict != "inconclusive" {
		t.Fatalf("verdict %s", row.Verdict)
	}
	c2 := baseCase()
	c2.OwnerResponse = resp(`{"note":"a","note":"b"}`)
	if row := buildOne(t, c2); row.Verdict != "inconclusive" {
		t.Fatalf("dup verdict %s", row.Verdict)
	}
}

func TestValidationAndNoMarkerLeak(t *testing.T) {
	c := baseCase()
	c.Owner = "bob"
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Fatal("same identity accepted")
	}
	c = baseCase()
	c.PrivatePaths, c.PrivateMarkers = nil, nil
	if _, err := Build(Input{Cases: []Case{c}}, Options{}); err == nil {
		t.Fatal("no private declaration accepted")
	}
	rep, err := Build(Input{Cases: []Case{baseCase()}}, Options{FailOnUnexplained: true})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Gate.Tripped {
		t.Fatal("gate not tripped")
	}
	text := RenderText(rep)
	if strings.Contains(text, "alice-private-note-xyz") {
		t.Fatal("marker leaked into render")
	}
	raw, _ := json.Marshal(rep)
	if _, err := ParseReport(raw); err != nil {
		t.Fatal(err)
	}
}

func TestParseInputStrict(t *testing.T) {
	if _, err := ParseInput([]byte(`{"cases":[],"cases":[]}`)); err == nil {
		t.Fatal("duplicate key accepted")
	}
	if _, err := ParseInput([]byte(`{"cases":[],"bogus":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := ParseInput([]byte(`{"Cases":[]}`)); err == nil {
		t.Fatal("case-variant key accepted")
	}
}

func TestBundledSample(t *testing.T) {
	raw, err := os.ReadFile("../../../examples/norm-audit.json")
	if err != nil {
		t.Fatal(err)
	}
	in, err := ParseInput(raw)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Build(in, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 5 || rep.Dangerous != 1 || rep.Risky != 1 ||
		rep.Safe != 1 || rep.Unexplained != 1 || rep.Inconclusive != 1 {
		t.Fatalf("sample counts %+v", rep)
	}
}

func FuzzParseInput(f *testing.F) {
	f.Add([]byte(`{"cases":[]}`))
	f.Add([]byte(`not json`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		in, err := ParseInput(raw)
		if err == nil {
			_, _ = Build(in, Options{})
		}
	})
}

func BenchmarkBuild(b *testing.B) {
	in := Input{Cases: []Case{baseCase()}}
	for i := 0; i < b.N; i++ {
		if _, err := Build(in, Options{}); err != nil {
			b.Fatal(err)
		}
	}
}

func TestWildcardSubtreeAndVolatileNames(t *testing.T) {
	c := baseCase()
	c.OwnerResponse = resp(`{"note":"alice-private-note-xyz","meta":{"generatedAt":"t1","request_id":"r1"},"items":[{"note":"alice-private-note-xyz"}]}`)
	c.OwnerRepeats = nil
	c.AttackerResp = resp(`{"note":"alice-private-note-xyz","meta":{"generatedAt":"t2","request_id":"r2"},"items":[{"note":"redacted"}]}`)
	c.PrivatePaths = []string{"$.note", "$.items[0].note"}
	c.IgnorePaths = []string{"$.items[*]"}
	row := buildOne(t, c)
	if row.Verdict != "dangerous_normalisation" {
		t.Fatalf("wildcard subtree verdict %s %+v", row.Verdict, row)
	}
	if row.KnownVolatile != 2 {
		t.Fatalf("known volatile %d %+v", row.KnownVolatile, row)
	}
}
