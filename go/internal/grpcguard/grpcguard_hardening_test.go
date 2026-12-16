package grpcguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 6 (2026-12-16): adversarial FP/TP/boundary/
// unicode/huge shapes. Behaviour changes were confirmed
// failing first; comments name the bug each case pins.

// A gRPC media type is an essence, not a prefix: invented
// suffixes, a bare "+" or "-" and junk after a space must not
// manufacture a gRPC verdict, while the real grpc-web-text
// spelling and parameters after ";" must still detect.
func TestHardeningContentTypeEssence(t *testing.T) {
	for _, ct := range []string{
		"application/grpc+", "application/grpc-",
		"application/grpc-foo", "application/grpc-webfoo",
		"application/grpc junk", "application/grpc\tjunk",
		"application/grpc\u00a0", "application/grpc+proto/junk",
		"application/grpc\u2003+proto",
	} {
		entries := Analyze([]models.Exchange{
			withReqCT(ex("alice", "POST", "https://api.example.test/rpc", 200), ct),
		})
		if len(entries) != 0 {
			t.Errorf("content-type %q must not detect gRPC: %+v", ct, entries)
		}
	}
	for _, ct := range []string{
		"application/grpc-web-text",
		"application/grpc-web-text+proto",
		"application/grpc ; charset=utf-8",
		"application/grpc+proto; charset=utf-8",
	} {
		entries := Analyze([]models.Exchange{
			withReqCT(ex("alice", "POST", "https://api.example.test/rpc", 200), ct),
		})
		if !verdicts(entries)[VerdictMethod] {
			t.Errorf("content-type %q must detect gRPC: %+v", ct, entries)
		}
	}
}

// Method spelling is normalised like every sibling guard:
// "post", " POST " and "Post" are one aggregated entry, not
// three, and the padded spelling still matches the path rule.
func TestHardeningMethodNormalisationAggregates(t *testing.T) {
	url := "https://api.example.test/pkg.Svc/GetUser"
	entries := Analyze([]models.Exchange{
		ex("alice", "post", url, 200),
		ex("bob", " POST ", url, 200),
		ex("carol", "Post", url, 201),
	})
	if len(entries) != 1 || entries[0].Method != "POST" ||
		entries[0].Hits != 3 || len(entries[0].Identities) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

// Sensitive keywords match at a camel/underscore segment
// start, not buried inside an unrelated word: MigrantList
// (mi-GRANT) and Readministration (re-ADMIN-istration) are
// ordinary methods. Real shapes — segment, suffix segment,
// all-lower/all-upper spellings — still flag.
func TestHardeningSensitiveSegmentBoundaries(t *testing.T) {
	for _, method := range []string{
		"MigrantList", "Readministration", "GetUser",
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/pkg.Svc/"+method, 200),
		})
		if verdicts(entries)[VerdictSensitive] {
			t.Errorf("method %q must not flag sensitive: %+v", method, entries)
		}
		if !verdicts(entries)[VerdictMethod] {
			t.Errorf("method %q must still inventory: %+v", method, entries)
		}
	}
	for _, method := range []string{
		"DeleteUser", "UserDelete", "SoftDelete", "deleteuser",
		"EXPORTDATA", "Bulk_Export", "GrantRole", "DeleteÜser",
	} {
		entries := Analyze([]models.Exchange{
			withReqCT(ex("alice", "POST", "https://api.example.test/pkg.Svc/"+method, 200),
				"application/grpc"),
		})
		if !verdicts(entries)[VerdictSensitive] {
			t.Errorf("method %q must flag sensitive: %+v", method, entries)
		}
	}
	// Fullwidth lookalike letters are a different method name.
	entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST",
			"https://api.example.test/pkg.Svc/ＤeleteUser", 200), "application/grpc"),
	})
	if verdicts(entries)[VerdictSensitive] {
		t.Fatalf("fullwidth method must not flag sensitive: %+v", entries)
	}
}

// Reflection service names are case-sensitive protobuf
// identifiers (a lower-cased spelling is a different service),
// a prefixed reflection path with a gRPC content type still
// flags, lookalike error headers do not, and huge inputs
// neither echo nor blow up the detail.
func TestHardeningReflectionCaseHugeAndHeaderLookalikes(t *testing.T) {
	lower := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST",
			"https://api.example.test/grpc.reflection.v1.serverreflection/ServerReflectionInfo",
			200), "application/grpc"),
	})
	if verdicts(lower)[VerdictReflection] {
		t.Fatalf("lowercase service must not flag reflection: %+v", lower)
	}
	prefixed := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST",
			"https://api.example.test/api/grpc.reflection.v1.ServerReflection/ServerReflectionInfo/",
			200), "application/grpc"),
	})
	if !verdicts(prefixed)[VerdictReflection] {
		t.Fatalf("prefixed reflection must flag: %+v", prefixed)
	}
	lookalike := withRespHeaders(
		ex("alice", "POST", "https://api.example.test/pkg.Svc/GetUser", 500),
		models.HeaderRecord{Name: "x-grpc-message", Present: true},
		models.HeaderRecord{Name: "grpc-message", Present: false},
	)
	if entries := Analyze([]models.Exchange{lookalike}); len(entries) != 0 {
		t.Fatalf("lookalike/absent error headers must not flag: %+v", entries)
	}
	hugeCT := "application/grpc" + strings.Repeat("x", 1<<20)
	if entries := Analyze([]models.Exchange{
		withReqCT(ex("alice", "POST", "https://api.example.test/rpc", 200), hugeCT),
	}); len(entries) != 0 {
		t.Fatalf("huge invented content type must not flag: %d entries", len(entries))
	}
	many := make([]models.Exchange, 0, 2000)
	for i := 0; i < 2000; i++ {
		many = append(many, ex("alice", "POST",
			"https://api.example.test/pkg.Svc/GetUser", 200))
	}
	entries := Analyze(many)
	if len(entries) != 1 || entries[0].Hits != 2000 {
		t.Fatalf("huge aggregation = %+v", entries)
	}
}
