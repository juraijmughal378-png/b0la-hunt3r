package enumeration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28 (wave C): encoded separators pooling
// distinct routes, parent IDs pooling distinct subtrees,
// host spelling splits, and hex-spelled ID walks.

func r28Walk(label, format string, ids ...int) []models.Exchange {
	out := []models.Exchange{}
	for _, id := range ids {
		out = append(out, ex(label, fmt.Sprintf(format, id), 200))
	}
	return out
}

func TestReview20261228EncodedSeparatorNotRouteStructure(t *testing.T) {
	// /api%2Fusers/N is one segment "api/users" plus an ID,
	// not the /api/users/{id} family: pooling the two
	// fabricated a six-ID walk from two three-ID halves.
	exchanges := r28Walk("alice", "https://lab.example.test/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		r28Walk("alice", "https://lab.example.test/api%%2Fusers/%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("encoded separator pooled distinct routes: %+v", got)
	}
	// Positive control: the encoded route walked in full is
	// still a walk, under its own family spelling.
	got := Analyze(r28Walk("alice",
		"https://lab.example.test/api%%2Fusers/%d", 1, 2, 3, 4, 5, 6))
	if len(got) != 1 || got[0].Verdict != VerdictWalk ||
		got[0].Family == "/api/users/{id}" {
		t.Fatalf("encoded-route walk = %+v", got)
	}
	// Positive control: percent-encoded digits are the same
	// object IDs a server decodes (%31 is 1).
	exchanges = nil
	for _, d := range []string{"%31", "%32", "%33", "%34", "%35", "%36"} {
		exchanges = append(exchanges,
			ex("alice", "https://lab.example.test/api/users/"+d, 200))
	}
	got = Analyze(exchanges)
	if len(got) != 1 || got[0].Verdict != VerdictWalk || got[0].DistinctIDs != 6 {
		t.Fatalf("encoded-digit walk missed: %+v", got)
	}
}

func TestReview20261228ParentIDsDoNotPoolSubtrees(t *testing.T) {
	// Three posts under user 1 plus three under user 2 is
	// not a six-ID walk of one family: the parent ID is
	// part of the object's identity (actionlevel tuple
	// rule), and collapsing it fabricated the walk.
	exchanges := r28Walk("alice", "https://lab.example.test/users/1/posts/%d", 1, 2, 3)
	exchanges = append(exchanges,
		r28Walk("alice", "https://lab.example.test/users/2/posts/%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct parents pooled into one walk: %+v", got)
	}
	// Query-carried IDs under distinct parents likewise.
	exchanges = r28Walk("alice", "https://lab.example.test/users/1/posts?id=%d", 1, 2, 3)
	exchanges = append(exchanges,
		r28Walk("alice", "https://lab.example.test/users/2/posts?id=%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("distinct parents pooled query walk: %+v", got)
	}
	// Positive control: one parent walked in full.
	got := Analyze(r28Walk("alice",
		"https://lab.example.test/users/1/posts/%d", 1, 2, 3, 4, 5, 6))
	if len(got) != 1 || got[0].Verdict != VerdictWalk ||
		got[0].Family != "/users/{id}/posts/{id}" {
		t.Fatalf("single-parent walk = %+v", got)
	}
}

func TestReview20261228HostSpellingsOneOrigin(t *testing.T) {
	// Punycode and unicode spellings of one host are one
	// origin (actionlevel review 2026-12-26); splitting
	// them hid the walk in two below-threshold halves.
	exchanges := r28Walk("alice", "https://münchen.lab/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		r28Walk("alice", "https://xn--mnchen-3ya.lab/api/users/%d", 4, 5, 6)...)
	got := Analyze(exchanges)
	if len(got) != 1 || got[0].DistinctIDs != 6 || got[0].Verdict != VerdictWalk {
		t.Fatalf("punycode/unicode split one origin: %+v", got)
	}
	// Fullwidth host letters fold the same way IDNA maps
	// them.
	exchanges = r28Walk("alice", "https://lab.test/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		r28Walk("alice", "https://ｌａｂ.test/api/users/%d", 4, 5, 6)...)
	got = Analyze(exchanges)
	if len(got) != 1 || got[0].DistinctIDs != 6 || got[0].Verdict != VerdictWalk {
		t.Fatalf("fullwidth host split one origin: %+v", got)
	}
	// Positive control: a Cyrillic-homograph host is a
	// different origin from the Latin host it imitates.
	exchanges = r28Walk("alice", "https://lab.test/api/users/%d", 1, 2, 3)
	exchanges = append(exchanges,
		r28Walk("alice", "https://lаb.test/api/users/%d", 4, 5, 6)...)
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("homograph host pooled with Latin host: %+v", got)
	}
}

func TestReview20261228HexIDWalk(t *testing.T) {
	// Hex-spelled sequential IDs are an enumeration walk
	// (actionlevel canonicalises 0x9 to 9); treating them
	// as non-numeric hid the whole walk.
	exchanges := []models.Exchange{}
	for i := 1; i <= 6; i++ {
		exchanges = append(exchanges, ex("alice",
			fmt.Sprintf("https://lab.example.test/api/users/0x%x", i), 200))
	}
	got := Analyze(exchanges)
	if len(got) != 1 || got[0].Verdict != VerdictWalk || got[0].DistinctIDs != 6 {
		t.Fatalf("hex walk missed: %+v", got)
	}
	// Leading zeros in hex are the same object: 0x01..0x03
	// plus 0x1..0x3 is three distinct IDs, below threshold.
	exchanges = nil
	for _, s := range []string{"0x01", "0x02", "0x03", "0x1", "0x2", "0x3"} {
		exchanges = append(exchanges,
			ex("alice", "https://lab.example.test/api/users/"+s, 200))
	}
	if got := Analyze(exchanges); len(got) != 0 {
		t.Fatalf("hex leading zeros split one object: %+v", got)
	}
	// Positive control: a plain decimal walk still reports,
	// and a hex-spelled query ID walks too.
	got = Analyze(r28Walk("alice", "https://lab.example.test/api/users/%d", 1, 2, 3, 4, 5))
	if len(got) != 1 || got[0].Verdict != VerdictWalk {
		t.Fatalf("decimal walk = %+v", got)
	}
	exchanges = nil
	for i := 1; i <= 6; i++ {
		exchanges = append(exchanges, ex("alice",
			fmt.Sprintf("https://lab.example.test/api/users?id=0x%x", i), 200))
	}
	got = Analyze(exchanges)
	if len(got) != 1 || got[0].Verdict != VerdictWalk {
		t.Fatalf("hex query walk missed: %+v", got)
	}
	if strings.Contains(got[0].Detail(), "0x") {
		t.Fatalf("detail leaked raw hex ID: %q", got[0].Detail())
	}
}
