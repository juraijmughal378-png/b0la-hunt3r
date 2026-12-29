package amplify

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Duplicate keys are judged worst-first everywhere else
// in this package (query envelopes, operations fields),
// because parsers disagree on first vs last. The
// errors-only response check decoded into a map, so a
// repeated "data" key kept only the last value: a
// response carrying real data beside errors, with a
// trailing "data":null duplicate, read as errors-only
// and the sensitive-alias pack that executed was
// suppressed entirely.
func TestDuplicateDataKeyNotErrorsOnly20261229c(t *testing.T) {
	aliases := "mutation { a1: verifyOtp a2: verifyOtp a3: verifyOtp }"
	exchange := ex("alice", "POST", gqlURL, 200, gqlBody(aliases))
	exchange.ResponseBody = `{"data":{"a1":false},"errors":[{"message":"x"}],"data":null}`
	entries := Analyze([]models.Exchange{exchange})
	if e := find(entries, VerdictSensitiveAlias); e == nil || !e.Loud ||
		e.MaxSensitiveRepeats != 3 {
		t.Fatalf("duplicate data key suppressed executed aliases: %+v", entries)
	}

	// Positive controls: a genuinely errors-only body —
	// including one whose duplicate data keys are both
	// null — still suppresses; partial data beside
	// errors without duplicates still counts.
	for _, resp := range []string{
		`{"errors":[{"message":"x"}]}`,
		`{"data":null,"errors":[{"message":"x"}],"data":null}`,
	} {
		quiet := ex("alice", "POST", gqlURL, 200, gqlBody(aliases))
		quiet.ResponseBody = resp
		if entries := Analyze([]models.Exchange{quiet}); len(entries) != 0 {
			t.Fatalf("resp %q executed nothing, got %+v", resp, entries)
		}
	}
	partial := ex("alice", "POST", gqlURL, 200, gqlBody(aliases))
	partial.ResponseBody = `{"data":{"a1":false},"errors":[{"message":"x"}]}`
	if e := find(Analyze([]models.Exchange{partial}),
		VerdictSensitiveAlias); e == nil || e.MaxSensitiveRepeats != 3 {
		t.Fatalf("partial execution lost: %+v", e)
	}
}
