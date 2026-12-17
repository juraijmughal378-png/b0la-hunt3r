package amplify

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave55Batch(query string, n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = `{"query":"` + query + `"}`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func wave55Find(entries []Entry, verdict string) *Entry {
	for i := range entries {
		if entries[i].Verdict == verdict {
			return &entries[i]
		}
	}
	return nil
}

func TestWave55PaddingAndTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: " alice ", Method: " post ", Status: 200,
		URL:         "https://lab/graphql;jsessionid=SECRETVALUE",
		RequestBody: wave55Batch(`query { user }`, 10),
	}})
	if len(entries) != 1 || entries[0].Method != "POST" ||
		entries[0].Template != "/graphql" ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("padding/matrix not normalised: %+v", entries)
	}
}

func TestWave55SensitiveFieldPositionOnly(t *testing.T) {
	for _, q := range []string{
		`query { user(code: \"x\") }`,
		`query { otp: user }`,
		`query { user @auth }`,
		`query { ... on Login { user } }`,
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://lab/graphql", RequestBody: wave55Batch(q, 10),
		}})
		if wave55Find(entries, VerdictLargeBatch) != nil {
			t.Fatalf("non-field sensitive name %q made batch loud: %+v", q, entries)
		}
	}
	// A real sensitive field still makes it loud.
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "POST", Status: 200,
		URL: "https://lab/graphql", RequestBody: wave55Batch(`query { login }`, 10),
	}})
	if wave55Find(entries, VerdictLargeBatch) == nil {
		t.Fatalf("sensitive field batch not loud: %+v", entries)
	}
}

func TestWave55SkippedUnaliasedAndNested(t *testing.T) {
	for _, q := range []string{
		`query { login @skip(if: true) }`,
		`query { a1: login(x: {y: 1}) @include(if: false) a2: login @skip(if: true) a3: login @skip(if: true) }`,
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://lab/graphql", RequestBody: wave55Batch(q, 10),
		}})
		if wave55Find(entries, VerdictLargeBatch) != nil ||
			wave55Find(entries, VerdictSensitiveAlias) != nil {
			t.Fatalf("skipped field %q counted: %+v", q, entries)
		}
	}
}

func TestWave55GetSemicolonQuery(t *testing.T) {
	entries := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: "https://lab/graphql?x=1;query=query%20%7B%20a1%3Alogin%20a2%3Alogin%20a3%3Alogin%20%7D",
	}})
	if wave55Find(entries, VerdictSensitiveAlias) == nil {
		t.Fatalf("semicolon-separated GET query missed: %+v", entries)
	}
}

func TestWave55DuplicateQueryKeyWorstFirst(t *testing.T) {
	for _, body := range []string{
		`{"query":"query { a1: login a2: login a3: login }","query":"query { user }"}`,
		`{"query":"query { user }","query":"query { a1: login a2: login a3: login }"}`,
	} {
		entries := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://lab/graphql", RequestBody: body,
		}})
		e := wave55Find(entries, VerdictSensitiveAlias)
		if e == nil || e.MaxSensitiveRepeats != 3 {
			t.Fatalf("duplicate query variant hidden: %s -> %+v", body, entries)
		}
	}
}
