package versiondrift

// Hardening wave 46 (2026-12-17): identity/method padding,
// canonical version spellings, matrix/dot/backslash paths,
// cross-host family separation, malformed recordings.

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func TestWave46IdentityAndMethodPadding(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex(" alice ", " get ", "http://lab/api/v1/users/4", 200),
		ex("alice\u200b", "GET", "http://lab/api/v1/users/4", 200),
		ex("alice\nFAKE-LINE", "G\x00ET", "http://lab/api/v2/users/4", 403),
	}))
	for _, v := range f.Variants {
		if !reflect.DeepEqual(v.Identities, []string{"alice"}) {
			t.Fatalf("variant %s identities = %q, want [alice]", v.Name, v.Identities)
		}
		if !reflect.DeepEqual(v.Methods, []string{"GET"}) {
			t.Fatalf("variant %s methods = %q, want [GET]", v.Name, v.Methods)
		}
	}
	if strings.Contains(f.Detail(), "FAKE") || strings.Contains(f.Detail(), "\n") {
		t.Fatalf("detail injection: %q", f.Detail())
	}
}

func TestWave46CanonicalVersionSpellings(t *testing.T) {
	// v02, V2 and v2.0 are the same variant as v2; treating
	// them as separate variants fabricates asymmetry.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v02/users/4", 403),
		ex("alice", "GET", "http://lab/api/V2/users/4", 200),
		ex("alice", "GET", "http://lab/api/v2.0/users/4", 200),
		ex("alice", "GET", "http://lab/api/v3/users/4", 403),
	}))
	if f.Verdict != VerdictUniform {
		t.Fatalf("verdict = %s, want uniform (v2 both refuses and serves): %+v", f.Verdict, f)
	}
	if got := variantNames(f); !reflect.DeepEqual(got, []string{"v2.0", "v3"}) {
		t.Fatalf("variants = %v, want [v2.0 v3] (most specific spelling)", got)
	}
}

func TestWave46MatrixDotAndBackslashPaths(t *testing.T) {
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/v2;jsessionid=SHORTSECRET/users/4", 403),
		ex("alice", "GET", "http://lab/api/./v2/users/4", 403),
		ex("alice", "GET", "http://lab/api/x/../v2/users/4", 403),
		ex("alice", "GET", `http://lab/api\v2\users\4`, 403),
		ex("alice", "GET", "http://lab/api/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry || f.Template != "/api/users/{id}" {
		t.Fatalf("family = %+v, want asymmetry on /api/users/{id}", f)
	}
	if strings.Contains(f.Template+f.Detail(), "SHORTSECRET") {
		t.Fatalf("matrix secret leaked: %+v", f)
	}
}

func TestWave46CrossHostFamiliesDoNotMerge(t *testing.T) {
	// A refusal on one service and a serve on another is
	// not version drift.
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test/api/v2/users/4", 403),
		ex("alice", "GET", "https://b.example.test/api/users/4", 200),
		ex("alice", "GET", "https://a.example.test:8443/api/users/4", 200),
	})
	for _, f := range families {
		if f.Verdict == VerdictAsymmetry {
			t.Fatalf("cross-host asymmetry fabricated: %+v", f)
		}
	}
	// Default-port and percent-host spellings of one host
	// still group.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "https://a.example.test:443/api/v2/users/4", 403),
		ex("alice", "GET", "https://%61.example.test/api/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("same-host spellings split: %+v", f)
	}
}

func TestWave46MalformedRecordingsDoNotFabricate(t *testing.T) {
	families := Analyze([]models.Exchange{
		ex("alice", "GET", "", 403),
		ex("alice", "GET", "://bad", 403),
		ex("alice", "GET", "https://a.example.test/v2", 200),
	})
	for _, f := range families {
		if f.Verdict == VerdictAsymmetry {
			t.Fatalf("malformed recording fabricated asymmetry: %+v", f)
		}
	}
	// Relative recordings still family-group.
	f := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "/api/v2/users/4", 403),
		ex("alice", "GET", "/api/users/4", 200),
	}))
	if f.Verdict != VerdictAsymmetry {
		t.Fatalf("relative family = %+v, want asymmetry", f)
	}
}
