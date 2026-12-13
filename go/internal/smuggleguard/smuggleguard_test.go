package smuggleguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func hdr(names ...string) []models.HeaderRecord {
	out := []models.HeaderRecord{}
	for _, n := range names {
		out = append(out, models.HeaderRecord{Name: n, Present: true})
	}
	return out
}

func exchange(status int, req, resp []models.HeaderRecord) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "POST",
		URL: "https://app.example.test/submit", Status: status,
		RequestHeaders: req, ResponseHeaders: resp}
}

func TestCLTEBothServedLoud(t *testing.T) {
	for _, status := range []int{200, 302} {
		entries := Analyze([]models.Exchange{
			exchange(status, hdr("content-length", "transfer-encoding"), hdr()),
		})
		if len(entries) != 1 || entries[0].Verdict != VerdictCLTEBothServed || !entries[0].Loud {
			t.Fatalf("status %d entries = %+v", status, entries)
		}
	}
}

func TestCLTEBothRefusedQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange(400, hdr("content-length", "transfer-encoding"), hdr()),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCLTEBothRefused || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestObfuscatedNamesLoud(t *testing.T) {
	for _, name := range []string{
		"transfer_encoding", "x-transfer-encoding",
		"transfer-encoding ", " transfer-encoding",
	} {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr("content-length", name), hdr()),
		})
		by := verdicts(entries)
		e, ok := by[VerdictTEObfuscatedName]
		if !ok || !e.Loud || len(e.Headers) != 1 {
			t.Fatalf("name %q entries = %+v", name, entries)
		}
	}
	// Refused obfuscated probe: no loud verdict.
	entries := Analyze([]models.Exchange{
		exchange(400, hdr("transfer_encoding"), hdr()),
	})
	if len(entries) != 0 {
		t.Fatalf("refused obfuscated entries = %+v", entries)
	}
}

func TestLegitTEHeaderNotObfuscated(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange(200, hdr("te", "content-length"), hdr()),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestResponseCLTELoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange(200, hdr(), hdr("content-length", "transfer-encoding")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictResponseCLTE || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestChunkedRequestQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		exchange(200, hdr("transfer-encoding"), hdr()),
		exchange(500, hdr("transfer-encoding"), hdr()),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictChunkedRequest || entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestNilHeadersUnjudgeable(t *testing.T) {
	entries := Analyze([]models.Exchange{exchange(200, nil, nil)})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	// One captured side still judged.
	entries = Analyze([]models.Exchange{
		exchange(200, nil, hdr("content-length", "transfer-encoding")),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictResponseCLTE {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationAndSort(t *testing.T) {
	bob := exchange(201, hdr("content-length", "transfer-encoding"), hdr())
	bob.IdentityLabel = "bob"
	entries := Analyze([]models.Exchange{
		exchange(200, hdr("transfer-encoding"), hdr()),
		exchange(200, hdr("content-length", "transfer-encoding"), hdr()),
		bob,
	})
	if len(entries) != 2 || !entries[0].Loud {
		t.Fatalf("entries = %+v", entries)
	}
	loud := entries[0]
	if loud.Hits != 2 || len(loud.Identities) != 2 ||
		len(loud.Statuses) != 2 || loud.Statuses[0] != 200 {
		t.Fatalf("loud = %+v", loud)
	}
}

func TestDetailAndTemplate(t *testing.T) {
	for _, verdict := range []string{
		VerdictCLTEBothServed, VerdictCLTEBothRefused,
		VerdictTEObfuscatedName, VerdictResponseCLTE,
		VerdictChunkedRequest,
	} {
		e := Entry{Template: "/submit", Method: "POST", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Headers: []string{"transfer_encoding"}}
		d := e.Detail()
		if !strings.Contains(d, "/submit") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
		if e.Loud {
			_ = d
		}
	}
	loud := Entry{Template: "/submit", Method: "POST",
		Verdict: VerdictCLTEBothServed, Loud: true,
		Identities: []string{"alice"}, Hits: 1, Statuses: []int{200}}
	if d := loud.Detail(); !strings.Contains(d, "signal only") ||
		!strings.Contains(d, "fix") {
		t.Fatalf("loud detail = %s", d)
	}
	if got := templateOf("https://app.example.test/users/42"); got != "/users/{id}" {
		t.Fatalf("templateOf = %q", got)
	}
	if got := templateOf("://bad"); got != "/" {
		t.Fatalf("templateOf bad = %q", got)
	}
}
