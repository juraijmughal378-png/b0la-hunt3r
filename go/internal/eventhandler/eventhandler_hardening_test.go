package eventhandler

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Ordering contract, exercised hard: loud entries first,
// then method, then template. Many templates per group so
// the template tie-break is genuinely compared, not
// stumbled over once.
//
// Note: the final verdict tie-break in Analyze's sort is
// unreachable today — loudness is a function of verdict
// (dangerous is loud, inline is quiet), so two entries
// sharing method and template always separate on loudness
// first. It stays as defensive ordering; this test pins
// the reachable order exactly.
func TestHardeningSortLoudMethodTemplate(t *testing.T) {
	paths := []string{"alpha", "bravo", "charlie", "delta",
		"echo", "foxtrot", "golf", "hotel"}
	const inline = `<button onclick="save()">x</button>`
	var exchanges []models.Exchange
	// Insert in reverse path order so the sort has real
	// work to do regardless of map iteration order.
	for i := len(paths) - 1; i >= 0; i-- {
		rawURL := "https://app.example.test/" + paths[i]
		exchanges = append(exchanges,
			covExchange("alice", "GET", 200, rawURL, covHandler),
			covExchange("alice", "GET", 200, rawURL, inline),
			covExchange("alice", "POST", 200, rawURL, inline),
		)
	}

	entries := Analyze(exchanges)
	if len(entries) != 3*len(paths) {
		t.Fatalf("got %d entries, want %d: %+v",
			len(entries), 3*len(paths), entries)
	}
	type want struct {
		method, template, verdict string
		loud                      bool
	}
	var wants []want
	for _, p := range paths {
		wants = append(wants, want{"GET", "/" + p, VerdictDangerousHandler, true})
	}
	for _, p := range paths {
		wants = append(wants, want{"GET", "/" + p, VerdictInlineHandlers, false})
	}
	for _, p := range paths {
		wants = append(wants, want{"POST", "/" + p, VerdictInlineHandlers, false})
	}
	for i, e := range entries {
		w := wants[i]
		if e.Method != w.method || e.Template != w.template ||
			e.Verdict != w.verdict || e.Loud != w.loud {
			t.Fatalf("entries[%d] = %s %s %s loud=%v, want %s %s %s loud=%v",
				i, e.Method, e.Template, e.Verdict, e.Loud,
				w.method, w.template, w.verdict, w.loud)
		}
		if e.Hits != 1 {
			t.Fatalf("entries[%d] hits = %d, want 1", i, e.Hits)
		}
	}
}

// Handlers on the root path and on a matrix-parameter-only
// path aggregate under the "/" template, loud and quiet
// kept apart.
func TestHardeningRootTemplateAggregation(t *testing.T) {
	const inline = `<button onclick="save()">x</button>`
	entries := Analyze([]models.Exchange{
		covExchange("alice", "GET", 200, "https://app.example.test/", inline),
		covExchange("alice", "GET", 200,
			"https://app.example.test/;jsessionid=abc", inline),
		covExchange("alice", "GET", 200, "https://app.example.test/", covHandler),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if !entries[0].Loud || entries[0].Template != "/" ||
		entries[0].Verdict != VerdictDangerousHandler || entries[0].Hits != 1 {
		t.Fatalf("loud entry = %+v", entries[0])
	}
	if entries[1].Loud || entries[1].Template != "/" ||
		entries[1].Verdict != VerdictInlineHandlers || entries[1].Hits != 2 {
		t.Fatalf("quiet entry = %+v", entries[1])
	}
}
