package smuggleguard

import (
	"strings"
	"sync"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Hardening wave 4 (2026-12-16): adversarial FP/TP shapes.

// Obfuscated Content-Length names are the mirror desync
// primitive: a hop honouring content_length while another
// honours Transfer-Encoding disagrees on framing exactly
// like the TE spelling. Served must flag loud.
func TestHardeningObfuscatedCLName(t *testing.T) {
	for _, name := range []string{
		"content_length", "x-content-length", " content-length ",
	} {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr(name, "transfer-encoding"), hdr()),
		})
		found := false
		for _, e := range entries {
			if e.Loud && e.Verdict != VerdictChunkedRequest {
				found = true
			}
		}
		if !found {
			t.Errorf("name %q entries = %+v, want a loud obfuscated-CL verdict", name, entries)
		}
	}
}

// Duplicate framing headers served: two Content-Length (or
// two Transfer-Encoding) records are the classic CL.CL /
// TE.TE desync shape even with no second framing header.
func TestHardeningDuplicateFramingHeaders(t *testing.T) {
	for _, req := range [][]models.HeaderRecord{
		hdr("content-length", "Content-Length"),
		hdr("transfer-encoding", "transfer-encoding"),
	} {
		entries := Analyze([]models.Exchange{exchange(200, req, hdr())})
		found := false
		for _, e := range entries {
			if e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("req %v entries = %+v, want loud duplicate-framing", req, entries)
		}
	}
	// Refused duplicates are the good rejection: no loud.
	entries := Analyze([]models.Exchange{
		exchange(400, hdr("content-length", "content-length"), hdr()),
	})
	for _, e := range entries {
		if e.Loud {
			t.Fatalf("refused duplicate entries = %+v, want none loud", entries)
		}
	}
}

// More obfuscated TE spellings parsers disagree on:
// control-padded names, an internal space, and a trailing
// colon (double-colon wire shape). Response-side
// obfuscated framing beside a canonical partner is the
// same desync shape on the way back.
func TestHardeningMoreObfuscatedSpellings(t *testing.T) {
	for _, name := range []string{
		"transfer-encoding\x00", "\x1ftransfer-encoding",
		"transfer encoding", "transfer-encoding:",
	} {
		entries := Analyze([]models.Exchange{
			exchange(200, hdr("content-length", name), hdr()),
		})
		if _, ok := verdicts(entries)[VerdictTEObfuscatedName]; !ok {
			t.Errorf("name %q entries = %+v, want obfuscated-TE loud", name, entries)
		}
	}
	entries := Analyze([]models.Exchange{
		exchange(200, hdr(), hdr("content-length", "transfer_encoding")),
	})
	found := false
	for _, e := range entries {
		if e.Loud {
			found = true
		}
	}
	if !found {
		t.Fatalf("response obfuscated entries = %+v, want loud", entries)
	}
}

// Huge header lists aggregate deterministically and
// concurrent Analyze calls do not race.
func TestHardeningHugeAndConcurrent(t *testing.T) {
	names := []string{"content-length", "transfer-encoding"}
	for i := 0; i < 500; i++ {
		names = append(names, "x-filler-"+strings.Repeat("a", i%17))
	}
	ex := []models.Exchange{exchange(200, hdr(names...), hdr())}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if entries := Analyze(ex); len(entries) == 0 {
				t.Error("concurrent entries empty")
			}
		}()
	}
	wg.Wait()
}
