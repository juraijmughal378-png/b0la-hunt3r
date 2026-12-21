package oracle

import "testing"

func markerlessInput() MarkerlessDeleteInput {
	return MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":13,"BasketId":14`,
		PreStatus:    200,
		PreBody:      `{"data":{"Products":[{"BasketItem": {"id": 12, "BasketId": 14}},{"BasketItem":{"id":13,"BasketId":14}}]}}`,
		WriteStatus:  200,
		PostStatus:   200,
		PostBody:     `{"data":{"Products":[{"BasketItem":{"id":13,"BasketId":14}}]}}`,
	}
}

func TestJudgeMarkerlessDelete(t *testing.T) {
	if d := JudgeMarkerlessDelete(markerlessInput()); d.Verdict != Confirmed || d.Class != ClassObjectDelete {
		t.Fatalf("want CONFIRMED object_delete, got %+v", d)
	}
	// Defended: object intact, genuine refusal.
	in := markerlessInput()
	in.WriteStatus = 400
	in.PostBody = in.PreBody
	if d := JudgeMarkerlessDelete(in); d.Verdict != NotConfirmed || d.Class != "" {
		t.Fatalf("want NOT_CONFIRMED no class, got %+v", d)
	}
	// Systematic refusal, object intact: inconclusive.
	in.WriteStatus = 429
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Fatalf("429 want INCONCLUSIVE, got %+v", d)
	}
	// Object gone but write refused: unattributed.
	in = markerlessInput()
	in.WriteStatus = 403
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Fatalf("gone+403 want INCONCLUSIVE, got %+v", d)
	}
	// Control gone too: owner view broken.
	in = markerlessInput()
	in.PostBody = `{"data":{"Products":[]}}`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Fatalf("control gone want INCONCLUSIVE, got %+v", d)
	}
	// Weak token refuses.
	in = markerlessInput()
	in.ObjectToken = `"id":12`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive {
		t.Fatalf("weak token want INCONCLUSIVE, got %+v", d)
	}
	// No pre-state object: no judgement.
	in = markerlessInput()
	in.PreBody = `{"data":{"Products":[]}}`
	if d := JudgeMarkerlessDelete(in); d.Verdict != Inconclusive || d.Rule != RuleNoPreState {
		t.Fatalf("no pre-state want INCONCLUSIVE/no_canary_pre_state, got %+v", d)
	}
}

func FuzzJudgeMarkerlessDelete(f *testing.F) {
	f.Add(`{"id":12,"BasketId":14}`, `{"id":99,"BasketId":14}`, 200, `{"status":"success"}`)
	f.Add("", "", 0, "")
	f.Fuzz(func(t *testing.T, objectToken, controlToken string, writeStatus int, writeBody string) {
		pre := `{"items":[` + objectToken + `,` + controlToken + `]}`
		post := `{"items":[` + controlToken + `]}`
		d := JudgeMarkerlessDelete(MarkerlessDeleteInput{
			OwnerLabel: "alice", AccessedAs: "bob",
			ObjectToken: objectToken, ControlToken: controlToken,
			PreStatus: 200, PreBody: pre,
			WriteStatus: writeStatus, WriteBody: writeBody,
			PostStatus: 200, PostBody: post,
		})
		if d.Verdict == Confirmed && (d.Class != ClassObjectDelete || d.Reportable) {
			t.Fatalf("confirmed shape wrong: %+v", d)
		}
		if d.Verdict == NotConfirmed && d.Class != "" {
			t.Fatalf("class beside NOT_CONFIRMED: %+v", d)
		}
	})
}

func BenchmarkJudgeMarkerlessDelete(b *testing.B) {
	in := MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
		PreStatus:    200,
		PreBody:      `{"items":[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":99,"BasketId":14}}]}`,
		WriteStatus:  200, WriteBody: `{"status":"success"}`,
		PostStatus: 200,
		PostBody:   `{"items":[{"BasketItem":{"id":99,"BasketId":14}}]}`,
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = JudgeMarkerlessDelete(in)
	}
}
