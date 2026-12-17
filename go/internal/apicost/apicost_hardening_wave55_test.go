package apicost

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func wave55Ex(id, method, url, req, resp string, status int) models.Exchange {
	return models.Exchange{IdentityLabel: id, Method: method, URL: url,
		Status: status, RequestBody: req, ResponseBody: resp}
}

func TestWave55IdentityPaddingAndDupHits(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave55Ex(" alice ", "GET", "https://lab/api/items?limit=5000&limit=6000", "", "{}", 200),
		wave55Ex("alice\nFAKE", "GET", "https://lab/api/items?limit=5000", "", "{}", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" ||
		entries[0].MaxObserved != 6000 {
		t.Fatalf("padding/duplicate hits wrong: %+v", entries)
	}
	if strings.Contains(entries[0].Detail(), "FAKE") {
		t.Fatalf("identity injected: %q", entries[0].Detail())
	}
}

func TestWave55HostCanonicalisation(t *testing.T) {
	entries := Analyze([]models.Exchange{
		wave55Ex("alice", "GET", "https://APP.example.test.:443/api/items;jsessionid=SECRETVALUE?limit=5000", "", "{}", 200),
		wave55Ex("bob", "GET", "https://app.example.test/api/items?limit=5000", "", "{}", 200),
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		entries[0].Endpoint != "https://app.example.test/api/items" {
		t.Fatalf("host spellings split/leaked: %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		wave55Ex("alice", "GET", "https://aGVsbG8td29ybGQtdGhpcw.example.test/api/items?limit=5000", "", "{}", 200),
	})
	if len(entries) != 1 || strings.Contains(strings.ToLower(entries[0].Endpoint), "agvsbg8") {
		t.Fatalf("token subdomain recorded: %+v", entries)
	}
}

func TestWave55GraphQLDepthArgumentsOnly(t *testing.T) {
	deepArgs := `{"query":"query { f(x:{a:{b:{c:{d:{e:{f:{g:{h:{i:{j:1}}}}}}}}}}) }"}`
	entries := Analyze([]models.Exchange{
		wave55Ex("alice", "POST", "https://lab/graphql", deepArgs, "{}", 200),
	})
	if len(entries) != 0 {
		t.Fatalf("input-object nesting counted as depth: %+v", entries)
	}
}

func TestWave55UnusedFragmentAndSkippedAliases(t *testing.T) {
	unused := `{"query":"query { user } fragment F on T { ` +
		strings.Repeat("a: b ", 25) + `}"}`
	skipped := `{"query":"query { ` +
		strings.Repeat("a: b @skip(if: true) ", 25) + `}"}`
	for _, body := range []string{unused, skipped} {
		entries := Analyze([]models.Exchange{
			wave55Ex("alice", "POST", "https://lab/graphql", body, "{}", 200),
		})
		if len(entries) != 0 {
			t.Fatalf("non-executed aliases counted: %+v", entries)
		}
	}
	used := `{"query":"query { ...F } fragment F on T { ` +
		strings.Repeat("a: b ", 25) + `}"}`
	entries := Analyze([]models.Exchange{
		wave55Ex("alice", "POST", "https://lab/graphql", used, "{}", 200),
	})
	if len(entries) != 1 || entries[0].Kind != KindGraphQLAliases {
		t.Fatalf("spread fragment aliases missed: %+v", entries)
	}
}

func TestWave55RepeatedIdentityPadding(t *testing.T) {
	var exchanges []models.Exchange
	big := strings.Repeat("x", ExpensiveResponseThreshold)
	for i := 0; i < RepeatThreshold; i++ {
		id := "alice"
		if i%2 == 0 {
			id = " alice "
		}
		exchanges = append(exchanges,
			wave55Ex(id, "GET", "https://lab/api/report", "", big, 200))
	}
	found := false
	for _, e := range Analyze(exchanges) {
		if e.Verdict == VerdictRepeatedExpensive {
			found = true
			if len(e.Identities) != 1 || e.Identities[0] != "alice" {
				t.Fatalf("repeat identities split: %+v", e)
			}
		}
	}
	if !found {
		t.Fatalf("padded-identity repeats missed")
	}
}
