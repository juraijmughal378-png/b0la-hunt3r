package oracle

import "testing"

// Adversarial lane 2026-12-27 regressions.

func TestPrivateValueSubstringIsNotProof(t *testing.T) {
	for _, body := range []string{
		`{"fullName":"Alice Smithson"}`,
		`{"address":"112 Rose Street"}`,
	} {
		pv := []PrivateValue{
			{Field: "fullName", Value: "Alice Smith"},
			{Field: "address", Value: "12 Rose Street"},
		}
		d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
			PrivateValues: pv, Replay: result(200, body)})
		if d.Verdict == Confirmed {
			t.Fatalf("substring of a longer value confirmed: %s -> %+v", body, d)
		}
	}
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		PrivateValues: []PrivateValue{{Field: "fullName", Value: "Alice Smith"}},
		Replay:        result(200, `{"fullName":"Alice Smith"}`)})
	if d.Verdict != Confirmed {
		t.Fatalf("exact private value must still confirm: %+v", d)
	}
}

func TestRefusalBesideFailedOwnerBaselineInconclusive(t *testing.T) {
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		OwnerStatus: 404, Replay: result(404, `{"error":"not found"}`)})
	if d.Verdict != Inconclusive {
		t.Fatalf("failed owner baseline + refusal = %+v, want inconclusive", d)
	}
	d = Judge(Input{OwnerLabel: "alice", AccessedAs: "bob",
		OwnerStatus: 200, Replay: result(404, `{"error":"not found"}`)})
	if d.Verdict != NotConfirmed {
		t.Fatalf("good owner baseline + refusal = %+v, want not confirmed", d)
	}
}

func TestConfirmTwiceNonConfirmedNeedsSameIdentities(t *testing.T) {
	first := Decision{Verdict: NotConfirmed, Rule: RuleRefused,
		OwnerLabel: "alice", AccessedAs: "bob", Reason: "refused"}
	second := Decision{Verdict: NotConfirmed, Rule: RuleRefused,
		OwnerLabel: "carol", AccessedAs: "dave", Reason: "refused"}
	if out := ConfirmTwice(first, second); out.Verdict == NotConfirmed {
		t.Fatalf("different identities combined as enforcement: %+v", out)
	}
	second.OwnerLabel, second.AccessedAs = "alice", "bob"
	if out := ConfirmTwice(first, second); out.Verdict != NotConfirmed {
		t.Fatalf("same identities must combine: %+v", out)
	}
}

func TestCanonicalHashSnowflakeIDsDiffer(t *testing.T) {
	a := CanonicalHash(`{"id":9007199254740993,"body":"x"}`)
	b := CanonicalHash(`{"id":9007199254740992,"body":"x"}`)
	if a == b {
		t.Fatal("neighbour snowflake IDs hashed identical")
	}
	if CanonicalHash(`{"n":1.0}`) != CanonicalHash(`{"n":1}`) {
		t.Fatal("1.0 and 1 must still hash equal")
	}
}

func TestOrgVisibilityDowngrades(t *testing.T) {
	reg, marker := registryWith(t, "alice")
	d := Judge(Input{OwnerLabel: "alice", AccessedAs: "bob", Registry: reg,
		Replay: result(200, `{"body":"`+marker+`","visibility":"organization"}`)})
	if d.Verdict == Confirmed {
		t.Fatalf("org-visible canary confirmed as BOLA: %+v", d)
	}
}

func TestMarkerlessDeleteKeyReorderNotDeleted(t *testing.T) {
	pre := `[{"BasketItem":{"id":12,"BasketId":14}},{"BasketItem":{"id":99,"BasketId":14}}]`
	post := `[{"BasketItem":{"BasketId":14,"quantity":3,"id":12}},{"BasketItem":{"id":99,"BasketId":14}}]`
	d := JudgeMarkerlessDelete(MarkerlessDeleteInput{
		OwnerLabel: "alice", AccessedAs: "bob",
		ObjectToken:  `{"id":12,"BasketId":14}`,
		ControlToken: `{"id":99,"BasketId":14}`,
		PreStatus:    200, PreBody: pre,
		WriteStatus: 200, WriteBody: `{}`,
		PostStatus: 200, PostBody: post,
	})
	if d.Verdict == Confirmed {
		t.Fatalf("key reorder confirmed as deletion: %+v", d)
	}
}
