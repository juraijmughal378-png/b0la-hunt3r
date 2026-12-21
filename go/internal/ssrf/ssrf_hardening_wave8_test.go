package ssrf

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Extra wave 8: plural/bracket destination params, spaces
// in a URL path, internal name suffixes, identity/method
// folding, BOM/zero-width spellings.

func TestWave8PluralAndBracketDestinationParams(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/import", 200,
			`{"urls":["127.0.0.1"],"webhooks":["169.254.169.254"],"hosts":[2130706433]}`),
		exchange("alice", "GET",
			"https://app.example.com/import?url[]=10.0.0.5&config[callback]=192.168.1.1", 200, ""),
	})
	verdicts := map[string]bool{}
	for _, e := range entries {
		verdicts[e.Verdict] = true
	}
	if len(entries) != 5 || !verdicts[VerdictMetadataEndpointReferenced] ||
		!verdicts[VerdictInternalHostReferenced] {
		t.Fatalf("plural/bracket entries = %+v, want 5 incl metadata+internal", entries)
	}
	// Pluralising must not mint destinations from prose.
	entries = Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/import", 200,
			`{"statuses":["news"],"feeds":["news"],"counts":[42]}`),
	})
	if len(entries) != 0 {
		t.Fatalf("weak plural fields minted entries: %+v", entries)
	}
}

func TestWave8SpaceInURLPathAndBOM(t *testing.T) {
	for value, want := range map[string]string{
		"http://169.254.169.254/latest meta-data/": VerdictMetadataEndpointReferenced,
		"http://127.0.0.1/admin panel":             VerdictInternalHostReferenced,
		"\ufeffhttp://127.0.0.1/admin":             VerdictInternalHostReferenced,
	} {
		if got := hardeningVerdict(t, value, 200); got != want {
			t.Errorf("%q verdict = %q, want %q", value, got, want)
		}
	}
	// Prose that merely mentions a URL is not a destination.
	if got := hardeningVerdict(t, "see http://127.0.0.1/admin now", 200); got != "" {
		t.Errorf("prose verdict = %q, want no entry", got)
	}
}

func TestWave8InternalNameSuffixes(t *testing.T) {
	for value, want := range map[string]string{
		"http://localhost.localdomain/admin": VerdictInternalHostReferenced,
		"http://printer.home.arpa/admin":     VerdictInternalHostReferenced,
		"http://db.corp.localdomain/admin":   VerdictInternalHostReferenced,
		"http://localhost.evil.example/":     VerdictURLParamServed,
		"http://home.arpa.evil.example/":     VerdictURLParamServed,
		"http://notlocalhost.example/":       VerdictURLParamServed,
	} {
		if got := hardeningVerdict(t, value, 200); got != want {
			t.Errorf("%s verdict = %q, want %q", value, got, want)
		}
	}
}

func TestWave8IdentityAndMethodFolding(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange("alice, bob", "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("\u200balice", "GET", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
		exchange("alice FAKE-LINE", "get2", "https://app.example.com/fetch?url=http://127.0.0.1/", 200, ""),
	})
	if len(entries) != 2 {
		t.Fatalf("GET/GET2 merged or split wrongly: %+v", entries)
	}
	for _, e := range entries {
		if !reflect.DeepEqual(e.Identities, []string{"alice"}) {
			t.Fatalf("identities = %q, want [alice]", e.Identities)
		}
		if strings.Contains(e.Detail(), "FAKE") || strings.Contains(e.Detail(), "bob") {
			t.Fatalf("identity injection in detail: %q", e.Detail())
		}
	}
}

func TestWave8ZeroWidthParamNameAndBOMBody(t *testing.T) {
	entry := onlyEntry(t, Analyze([]models.Exchange{
		exchange("alice", "POST", "https://app.example.com/proxy", 200,
			"\ufeff{\"ur\u200bl\":\"127.0.0.1\"}"),
	}))
	if entry.Verdict != VerdictInternalHostReferenced || entry.Param != "url" {
		t.Fatalf("BOM/zero-width entry = %+v", entry)
	}
}
