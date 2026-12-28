package sensitivefile

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Wave J (2026-12-28): separator lookalikes, legacy %u /
// overlong-UTF-8 encodings and invisible fillers must not
// disguise a sensitive file; lookalike ordinary names and
// shareable templates stay quiet.
func TestReview20261228DisguisedSeparatorsAndLegacyEncoding(t *testing.T) {
	for _, u := range []string{
		"https://lab.test/.git\u2044config", // fraction slash
		"https://lab.test/.git\ufe68config", // small reverse solidus
		"https://lab.test/\u2024env",        // one dot leader
		"https://lab.test/wp\u2010config.php",
		"https://lab.test/docker\u2011compose.yml",
		"https://lab.test/id\u2017rsa", // double low line
		"https://lab.test/.e\u115fnv",  // Hangul filler
		"https://lab.test/%u002eenv",   // IIS %u encoding
		"https://lab.test/.git%u002fconfig",
		"https://lab.test/.git%c0%afconfig", // overlong UTF-8 slash
		"https://lab.test/%c0%aeenv",        // overlong UTF-8 dot
		"https://lab.test/.git%c0%9cconfig", // overlong UTF-8 backslash
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", u, 200)})
		if len(entries) != 1 || entries[0].Verdict != VerdictServed {
			t.Errorf("%q: entries=%+v, want one served", u, entries)
		}
	}
	for _, u := range []string{
		"https://lab.test/\u2024environment",
		"https://lab.test/wp\u2010config-sample.php",
		"https://lab.test/%u002eenv.example",
		"https://lab.test/api\u2044users",
		"https://lab.test/%252eenv", // double-encoded stays literal
		"https://lab.test/%25u002eenv",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", u, 200)}); len(got) != 0 {
			t.Errorf("control %q: %+v, want none", u, got)
		}
	}
	// Disguised and plain spellings are one endpoint.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://lab.test/.env", 403),
		ex("bob", "GET", "https://lab.test/\u2024env", 200),
		ex("carol", "GET", "https://lab.test/.git/config", 403),
		ex("dan", "GET", "https://lab.test/.git\u2044config", 200),
	})
	if len(entries) != 2 {
		t.Fatalf("pooling: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if e.Hits != 2 || e.Verdict != VerdictServed {
			t.Errorf("pooling entry %+v, want 2 hits served", e)
		}
	}
}

func TestReview20261228RotationAndArchiveSuffixes(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/config.php.bak.1", KindPHPConfig},
		{"/dump.sql.old.2", KindSQLDump},
		{"/backup.sql.zst", KindSQLDump},
		{"/config.php.tar.zst", KindPHPConfig},
		{"/.env.br", KindDotEnv},
		{"/id_rsa.lz4", KindPrivateKey},
		{"/notes.txt.bak.1", KindBackup},
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+tc.path, 200)})
		if len(entries) != 1 || entries[0].Kind != tc.kind {
			t.Errorf("%s: %+v, want one %s", tc.path, entries, tc.kind)
		}
	}
	for _, path := range []string{"/notes.zst", "/notes.br", "/backup.sql.txt", "/archive.2024"} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+path, 200)}); len(got) != 0 {
			t.Errorf("control %s: %+v, want none", path, got)
		}
	}
}

// Credential/PII echo honesty: double-encoded and
// hyphen-variant secrets, percent-encoded email labels,
// secret-bearing host labels (distinct hosts must not pool)
// and IPv6 zone ids must never print.
func TestReview20261228SecretEchoAndHostPooling(t *testing.T) {
	fake := "SHORT" + "FAKE" + "VALUE"
	doubleSeg := "%2573" + "k%252d" + "live" + fake
	hyphenSeg := "sk" + "\u2010" + "live" + fake
	for _, seg := range []string{doubleSeg, hyphenSeg} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/"+seg+"/.env", 200)})
		if len(entries) != 1 {
			t.Fatalf("segment: %+v", entries)
		}
		blob := entries[0].Endpoint + "|" + entries[0].Detail()
		if strings.Contains(blob, fake) || strings.Contains(blob, "live"+fake) {
			t.Errorf("secret segment leaked: %s", blob)
		}
	}
	for _, label := range []string{"alice%40example.test", "%2573" + "k%252d" + "live" + fake} {
		entries := Analyze([]models.Exchange{ex(label, "GET", "https://lab.test/.env", 200)})
		if len(entries) != 1 {
			t.Fatalf("label: %+v", entries)
		}
		blob := strings.Join(entries[0].Identities, ",") + "|" + entries[0].Detail()
		if strings.Contains(blob, "alice") || strings.Contains(blob, fake) {
			t.Errorf("label leaked: %s", blob)
		}
	}
	// Distinct secret-bearing hosts are distinct origins: a
	// refusal on one must not pool with a serve on the other.
	hostA := "sk" + "-" + "live" + "AAA" + fake + ".example.test"
	hostB := "sk" + "-" + "live" + "BBB" + fake + ".example.test"
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://"+hostA+"/.env", 403),
		ex("bob", "GET", "https://"+hostB+"/.env", 200),
	})
	if len(entries) != 2 {
		t.Errorf("secret hosts pooled: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Endpoint+e.Detail()), strings.ToLower(fake)) {
			t.Errorf("secret host leaked: %+v", e)
		}
	}
	// IPv6 zone id is a value, not host structure.
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://[::1%25"+fake+"]/.env", 200),
		ex("bob", "GET", "https://[::1%25other"+fake+"]/.env", 403),
	})
	if len(entries) != 2 {
		t.Errorf("zone hosts: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Endpoint+e.Detail()), strings.ToLower(fake)) {
			t.Errorf("zone leaked: %+v", e)
		}
	}
	// Hand-built Detail with a double-encoded secret segment.
	e := Entry{Method: "GET", Endpoint: "https://lab.test/" + doubleSeg + "/.env",
		Verdict: VerdictServed, Kind: KindDotEnv, Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := e.Detail(); strings.Contains(d, fake) {
		t.Errorf("hand-built detail leaked: %s", d)
	}
	// Positive controls: ordinary route/host words survive.
	entries = Analyze([]models.Exchange{ex("alice", "GET", "https://api.example.test/risk-management/.env", 200)})
	if len(entries) != 1 || !strings.Contains(entries[0].Endpoint, "api.example.test/risk-management/.env") {
		t.Errorf("control: %+v", entries)
	}
}
