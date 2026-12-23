package oracle

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

func hardeningMarker(t *testing.T) string {
	t.Helper()
	marker, err := canary.Mint()
	if err != nil {
		t.Fatal(err)
	}
	return marker
}

// A write that only bumps volatile fields (timestamps,
// versions, etags, request/trace ids — at any depth) is
// not proof of anything: NOT_CONFIRMED, never CONFIRMED.
func TestJudgeWriteVolatileOnlyChangeNotConfirmed(t *testing.T) {
	marker := hardeningMarker(t)
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`","state":"pending",`+
		`"updated_at":"2026-12-15T10:00:00Z","updatedAt":"t1","modified_at":"t1",`+
		`"last_modified":"t1","lastModified":"t1","etag":"e1","version":1,`+
		`"_version":1,"rev":"r1","_rev":"r1","request_id":"q1","requestId":"q1",`+
		`"trace_id":"tr1","server_time":"s1","timestamp":"ts1",`+
		`"meta":{"updated_at":"t1","version":1,"note":"keep"},`+
		`"history":[{"timestamp":"ts1","event":"created"}]}`, marker)
	post := snap(200, `{"id":"obj-1","body":"`+marker+`","state":"pending",`+
		`"updated_at":"2026-12-15T10:05:00Z","updatedAt":"t2","modified_at":"t2",`+
		`"last_modified":"t2","lastModified":"t2","etag":"e2","version":2,`+
		`"_version":2,"rev":"r2","_rev":"r2","request_id":"q2","requestId":"q2",`+
		`"trace_id":"tr2","server_time":"s2","timestamp":"ts2",`+
		`"meta":{"updated_at":"t2","version":99,"note":"keep"},`+
		`"history":[{"timestamp":"ts2","event":"created"}]}`, marker)
	if pre.ContentHash != post.ContentHash {
		t.Fatalf("volatile-only change altered canonical hash: %s -> %s", pre.ContentHash, post.ContentHash)
	}
	for _, method := range []string{"PUT", "PATCH", "POST", "DELETE"} {
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: method, Pre: pre, Post: post})
		if d.Verdict != NotConfirmed || d.Rule != RuleStateUnchanged {
			t.Fatalf("%s volatile-only: got %+v, want NOT_CONFIRMED/%s", method, d, RuleStateUnchanged)
		}
		if d.Reportable {
			t.Fatalf("%s volatile-only: single run must not be reportable", method)
		}
		if d.MarkerHash != canary.Hash(marker) {
			t.Fatalf("%s volatile-only: MarkerHash = %q, want canary hash", method, d.MarkerHash)
		}
		if strings.Contains(d.Reason, marker) {
			t.Fatalf("%s volatile-only: raw marker leaked into reason", method)
		}
	}
	// Volatile fields appearing/disappearing between reads
	// is equally meaningless.
	bare := snap(200, `{"id":"obj-1","body":"`+marker+`","state":"pending",`+
		`"meta":{"note":"keep"},"history":[{"event":"created"}]}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "PATCH", Pre: pre, Post: bare})
	if d.Verdict != NotConfirmed || d.Rule != RuleStateUnchanged {
		t.Fatalf("volatile fields dropped: got %+v, want NOT_CONFIRMED", d)
	}
}

// The object is still there and readable by the owner,
// but the marker is gone: that is an alteration under
// B's write, not a deletion and not a refusal.
func TestJudgeWriteMarkerStrippedObjectPresentConfirmedAltered(t *testing.T) {
	marker := hardeningMarker(t)
	pre := snap(200, `{"id":"obj-1","body":"secret `+marker+`","title":"mine"}`, marker)
	for _, tc := range []struct {
		name   string
		method string
		post   string
	}{
		{"body overwritten", "PUT", `{"id":"obj-1","body":"pwned","title":"mine"}`},
		{"body emptied", "PATCH", `{"id":"obj-1","body":"","title":"mine"}`},
		{"marker field removed", "PUT", `{"id":"obj-1","title":"mine"}`},
		{"lowercase method", " put ", `{"id":"obj-1","body":"pwned","title":"mine"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			post := snap(200, tc.post, marker)
			if !post.Exists || post.MarkerPresent {
				t.Fatalf("fixture wrong: post exists=%v markerPresent=%v", post.Exists, post.MarkerPresent)
			}
			d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: tc.method, Pre: pre, Post: post})
			if d.Verdict != Confirmed || d.Rule != RuleStateAltered || d.Class != ClassObjectWrite {
				t.Fatalf("got %+v, want CONFIRMED/%s/%s", d, RuleStateAltered, ClassObjectWrite)
			}
			if strings.Contains(d.Reason, marker) {
				t.Fatal("raw marker leaked into reason")
			}
		})
	}
}

// An unreadable post-state proves nothing, even when it
// looks like the object vanished: 5xx is INCONCLUSIVE.
func TestJudgeWritePost500Inconclusive(t *testing.T) {
	marker := hardeningMarker(t)
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	for _, status := range []int{500, 502, 503} {
		post := snap(status, `{"error":"boom"}`, marker)
		d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: post})
		if d.Verdict != Inconclusive || d.Rule != RuleStateAmbiguous {
			t.Fatalf("post %d: got %+v, want INCONCLUSIVE/%s", status, d, RuleStateAmbiguous)
		}
		if d.Reportable {
			t.Fatalf("post %d: inconclusive must not be reportable", status)
		}
	}
	// Post-state transport failure is ambiguous too, even
	// with no status at all.
	post := SnapshotFrom(replay.Result{TransportErr: "connection reset"}, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: post})
	if d.Verdict != Inconclusive || d.Rule != RuleStateAmbiguous {
		t.Fatalf("post transport error: got %+v, want INCONCLUSIVE/%s", d, RuleStateAmbiguous)
	}
}

// If B's write never got a response, no state change can
// be attributed to it — even if the object is gone after.
func TestJudgeWriteTransportErrorInconclusive(t *testing.T) {
	marker := hardeningMarker(t)
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	write := replay.Result{TransportErr: "dial tcp: connection refused"}
	for _, tc := range []struct {
		name string
		post Snapshot
	}{
		{"object gone after", snap(404, `{"error":"not found"}`, marker)},
		{"object altered after", snap(200, `{"id":"obj-1","body":"pwned"}`, marker)},
		{"object unchanged after", snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := JudgeWrite(WriteInput{
				OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE",
				Pre: pre, Write: write, Post: tc.post,
			})
			if d.Verdict != Inconclusive || d.Rule != RuleTransportError {
				t.Fatalf("got %+v, want INCONCLUSIVE/%s", d, RuleTransportError)
			}
			if !strings.Contains(d.Reason, "connection refused") {
				t.Fatalf("reason should carry the transport error: %q", d.Reason)
			}
		})
	}
}

// A POST that flips the owner's object state is its own
// class — never merged with a plain write — whether or
// not the transition actually took effect.
func TestJudgeWritePostClassStateTransition(t *testing.T) {
	marker := hardeningMarker(t)
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`","state":"pending"}`, marker)

	approved := snap(200, `{"id":"obj-1","body":"`+marker+`","state":"approved"}`, marker)
	d := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "POST", Pre: pre, Post: approved})
	if d.Verdict != Confirmed || d.Class != ClassStateTransition || d.Rule != RuleStateAltered {
		t.Fatalf("transition took effect: got %+v, want CONFIRMED/%s", d, ClassStateTransition)
	}

	// Refused transition: still classified as a state
	// transition attempt, just not confirmed.
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "post", Pre: pre, Post: pre})
	if d.Verdict != NotConfirmed || d.Class != ClassStateTransition || d.Rule != RuleStateUnchanged {
		t.Fatalf("transition refused: got %+v, want NOT_CONFIRMED/%s", d, ClassStateTransition)
	}

	// A POST that deletes the object is reclassified as a
	// delete: the observed state, not the verb, decides.
	gone := snap(410, `{"error":"gone"}`, marker)
	d = JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "POST", Pre: pre, Post: gone})
	if d.Verdict != Confirmed || d.Class != ClassObjectDelete || d.Rule != RuleStateDeleted {
		t.Fatalf("post deleted object: got %+v, want CONFIRMED/%s", d, ClassObjectDelete)
	}
}

func TestWriteFindingTitlePerClass(t *testing.T) {
	for _, tc := range []struct {
		class Class
		rule  string
		title string
	}{
		{ClassObjectDelete, RuleStateDeleted, "BOLA: bob deleted alice's private object"},
		{ClassObjectWrite, RuleStateAltered, "BOLA: bob modified alice's private object"},
		{ClassStateTransition, RuleStateAltered, "BOLA: bob transitioned state of alice's private object"},
	} {
		t.Run(string(tc.class), func(t *testing.T) {
			d := Decision{
				Verdict: Confirmed, Class: tc.class, Rule: tc.rule,
				Reportable: true, Reproductions: 2,
				OwnerLabel: "alice", AccessedAs: "bob",
				MarkerHash: strings.Repeat("a", 64),
			}
			f, ok := d.WriteFinding("http://127.0.0.1/notes/obj-1")
			if !ok {
				t.Fatal("reportable confirmed decision must project to a finding")
			}
			if f.Title != tc.title {
				t.Fatalf("title = %q, want %q", f.Title, tc.title)
			}
			if f.OwnerLabel != "alice" || f.AccessedAs != "bob" ||
				f.Endpoint != "http://127.0.0.1/notes/obj-1" || f.Reproductions != 2 {
				t.Fatalf("finding fields wrong: %+v", f)
			}
		})
	}
}

// Nothing short of a twice-confirmed write becomes a
// Finding: a single CONFIRMED is only a candidate.
func TestWriteFindingNonReportableRefusal(t *testing.T) {
	for _, tc := range []struct {
		name string
		d    Decision
	}{
		{"confirmed once, not reportable", Decision{Verdict: Confirmed, Class: ClassObjectDelete, OwnerLabel: "alice", AccessedAs: "bob"}},
		{"reportable but not confirmed", Decision{Verdict: NotConfirmed, Class: ClassObjectWrite, Reportable: true, OwnerLabel: "alice", AccessedAs: "bob"}},
		{"reportable but inconclusive", Decision{Verdict: Inconclusive, Class: ClassStateTransition, Reportable: true, OwnerLabel: "alice", AccessedAs: "bob"}},
		{"zero decision", Decision{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, ok := tc.d.WriteFinding("http://127.0.0.1/notes/obj-1")
			if ok || f != (models.Finding{}) {
				t.Fatalf("got ok=%v finding=%+v, want refusal with empty finding", ok, f)
			}
		})
	}

	// End to end: one JudgeWrite CONFIRMED refuses; the
	// same result confirmed twice projects.
	marker := hardeningMarker(t)
	pre := snap(200, `{"id":"obj-1","body":"`+marker+`"}`, marker)
	post := snap(404, `{"error":"not found"}`, marker)
	once := JudgeWrite(WriteInput{OwnerLabel: "alice", AccessedAs: "bob", Method: "DELETE", Pre: pre, Post: post})
	if once.Verdict != Confirmed {
		t.Fatalf("fixture: got %+v, want CONFIRMED", once)
	}
	if _, ok := once.WriteFinding("http://127.0.0.1/notes/obj-1"); ok {
		t.Fatal("single confirmed write must not become a finding")
	}
	twice := ConfirmTwice(once, once)
	f, ok := twice.WriteFinding("http://127.0.0.1/notes/obj-1")
	if !ok || f.Title != "BOLA: bob deleted alice's private object" || f.Reproductions != 2 {
		t.Fatalf("twice-confirmed: ok=%v finding=%+v", ok, f)
	}
}

func TestCanonicalHashDeterminism(t *testing.T) {
	body := `{"b":[3,{"y":2,"x":1}],"a":"text","n":42,"flag":true,"none":null}`
	want := CanonicalHash(body)
	for i := 0; i < 5; i++ {
		if got := CanonicalHash(body); got != want {
			t.Fatalf("run %d: hash not deterministic: %s != %s", i, got, want)
		}
	}
	// Key order and formatting carry no meaning.
	reordered := "{\n  \"none\": null, \"flag\": true, \"n\": 42,\n" +
		"  \"a\": \"text\", \"b\": [3, {\"x\": 1, \"y\": 2}]\n}"
	if got := CanonicalHash(reordered); got != want {
		t.Fatalf("key order/formatting changed hash: %s != %s", got, want)
	}
	// Array order does carry meaning.
	if CanonicalHash(`{"b":[1,2]}`) == CanonicalHash(`{"b":[2,1]}`) {
		t.Fatal("array reorder must change the hash")
	}
	// Any real content change changes the hash.
	if CanonicalHash(`{"a":"text"}`) == CanonicalHash(`{"a":"other"}`) {
		t.Fatal("content change must change the hash")
	}
	if CanonicalHash(`{"a":1}`) == CanonicalHash(`{"a":1,"b":2}`) {
		t.Fatal("added field must change the hash")
	}
	// Shape: 64 lowercase hex chars (SHA-256), even for
	// empty and non-JSON bodies, and stable for both.
	for _, b := range []string{"", "plain text body", "<html>hi</html>", "42", `"quoted"`} {
		h := CanonicalHash(b)
		if len(h) != 64 {
			t.Fatalf("hash of %q: len %d, want 64", b, len(h))
		}
		if _, err := hex.DecodeString(h); err != nil || h != strings.ToLower(h) {
			t.Fatalf("hash of %q is not lowercase hex: %q", b, h)
		}
		if CanonicalHash(b) != h {
			t.Fatalf("hash of %q not deterministic", b)
		}
	}
	if CanonicalHash("plain text body") == CanonicalHash("plain text bodx") {
		t.Fatal("non-JSON content change must change the hash")
	}
}

func TestCanonicalHashVolatileStripping(t *testing.T) {
	base := CanonicalHash(`{"id":"obj-1","body":"keep","meta":{"note":"keep"},"items":[{"sku":"a"}]}`)
	withVolatile := CanonicalHash(`{"id":"obj-1","body":"keep","updated_at":"t9","version":7,` +
		`"etag":"e9","request_id":"q9","timestamp":"ts9","trace_id":"tr9",` +
		`"meta":{"note":"keep","lastModified":"t9","_rev":"r9"},` +
		`"items":[{"sku":"a","modified_at":"t9","_version":3}]}`)
	if withVolatile != base {
		t.Fatalf("volatile keys at any depth must be stripped: %s != %s", withVolatile, base)
	}
	// A volatile-sounding key that is not on the list is
	// real content and must count.
	if CanonicalHash(`{"id":"obj-1","created_at":"t1"}`) ==
		CanonicalHash(`{"id":"obj-1","created_at":"t2"}`) {
		t.Fatal("created_at is not volatile; its change must change the hash")
	}
	// Spelling variants of volatile keys are stripped
	// too (2026-12-18): a timestamp under Updated_At /
	// lastModifiedAt must not confirm an alteration.
	if CanonicalHash(`{"id":"obj-1","Updated_At":"t1"}`) !=
		CanonicalHash(`{"id":"obj-1","Updated_At":"t2"}`) {
		t.Fatal("volatile spelling variant must be stripped")
	}
}

// Markers are masked to their hash before hashing: the
// hash binds to which marker was present without the raw
// marker ever entering the hashed material.
func TestCanonicalHashMarkerMasking(t *testing.T) {
	marker := hardeningMarker(t)
	other := hardeningMarker(t)
	masked := "canary-sha256:" + canary.Hash(marker)

	withMarker := CanonicalHash(`{"id":"obj-1","body":"secret ` + marker + `"}`)
	withMasked := CanonicalHash(`{"id":"obj-1","body":"secret ` + masked + `"}`)
	if withMarker != withMasked {
		t.Fatalf("marker must hash as its masked form: %s != %s", withMarker, withMasked)
	}
	// A different marker is different content.
	if withMarker == CanonicalHash(`{"id":"obj-1","body":"secret `+other+`"}`) {
		t.Fatal("different markers must hash differently")
	}
	// Marker absence is different content too.
	if withMarker == CanonicalHash(`{"id":"obj-1","body":"secret "}`) {
		t.Fatal("marker presence must change the hash")
	}
	// Same masking on the non-JSON path.
	if CanonicalHash("note: "+marker) != CanonicalHash("note: "+masked) {
		t.Fatal("non-JSON body: marker must hash as its masked form")
	}
	if CanonicalHash("note: "+marker) == CanonicalHash("note: "+other) {
		t.Fatal("non-JSON body: different markers must hash differently")
	}
	// The hash itself never contains the raw marker.
	if strings.Contains(withMarker, marker) {
		t.Fatal("raw marker present in canonical hash")
	}
}
