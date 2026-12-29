package headerpolicy

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane AF second pass: header-name folding.
// Underscore and dot spellings (cache_control,
// strict.transport.security) are folded to the canonical
// header by CGI-style stacks — the same folding
// cachepoison and methodoverride already apply — so a
// public cache directive or a weak HSTS value under
// those spellings must judge like the hyphen spelling.
func TestLaneAFUnderscoreDotHeaderNames20261229b(t *testing.T) {
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/account", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "authorization", Present: true},
		},
		ResponseHeaders: []models.HeaderRecord{
			{Name: "cache_control", Present: true, Value: "public, max-age=60"},
		},
	}})
	found := false
	for _, e := range es {
		if e.Verdict == VerdictPrivatePublicCache {
			found = true
		}
	}
	if !found {
		t.Errorf("cache_control public: got %v, want %s", es, VerdictPrivatePublicCache)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/account", Status: 200,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "strict.transport.security", Present: true, Value: "max-age=0"},
		},
	}})
	weak, missing := false, false
	for _, e := range es {
		weak = weak || e.Verdict == VerdictHSTSWeak
		missing = missing || e.Verdict == VerdictHSTSMissing
	}
	if !weak || missing {
		t.Errorf("dot HSTS weak: got %v, want %s and no %s", es, VerdictHSTSWeak, VerdictHSTSMissing)
	}
	// Positive controls: a private directive under the
	// underscore spelling raises no public verdict, and a
	// strong HSTS value under the underscore spelling is
	// neither weak nor missing.
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/account", Status: 200,
		RequestHeaders: []models.HeaderRecord{
			{Name: "authorization", Present: true},
		},
		ResponseHeaders: []models.HeaderRecord{
			{Name: "cache_control", Present: true, Value: "private, no-store"},
		},
	}})
	for _, e := range es {
		if e.Verdict == VerdictPrivatePublicCache {
			t.Errorf("cache_control private: got %v, want no %s", es, VerdictPrivatePublicCache)
		}
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/account", Status: 200,
		ResponseHeaders: []models.HeaderRecord{
			{Name: "strict_transport_security", Present: true, Value: "max-age=31536000; includeSubDomains"},
		},
	}})
	for _, e := range es {
		if e.Verdict == VerdictHSTSWeak || e.Verdict == VerdictHSTSMissing {
			t.Errorf("underscore HSTS strong: got %v, want no HSTS verdict", es)
		}
	}
}
