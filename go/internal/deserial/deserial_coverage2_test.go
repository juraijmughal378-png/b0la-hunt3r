package deserial

import (
	"strings"
	"testing"
)

// Coverage hardening, 2026-12-11 extra session. The
// uncovered branches were onlyRefused's empty list,
// detectMarkers' empty body, hasBase64Pickle's
// over-long token skip, isPickleStream's
// non-protocol non-prefix form, isPickleOpcode's
// rejection, and endpointTemplate's unparseable URL
// and ID-segment fold.
func TestOnlyRefusedEdges(t *testing.T) {
	if onlyRefused(nil) {
		t.Fatalf("empty statuses must not be refused-only")
	}
	if !onlyRefused([]int{403, 404}) {
		t.Fatalf("all-4xx must be refused-only")
	}
	if onlyRefused([]int{403, 500}) {
		t.Fatalf("4xx mixed with 5xx must not be refused-only")
	}
}

func TestDetectMarkersEmpty(t *testing.T) {
	if got := detectMarkers(""); got != nil {
		t.Fatalf("empty body = %v", got)
	}
}

func TestHasBase64PickleLongTokenSkipped(t *testing.T) {
	// A single base64 token over the 1 MiB decode cap
	// is skipped, not decoded.
	body := strings.Repeat("A", (1<<20)+1)
	if hasBase64Pickle(body) {
		t.Fatalf("over-long token must be skipped")
	}
}

func TestIsPickleStreamEdges(t *testing.T) {
	if isPickleStream([]byte("XXXX.")) {
		t.Fatalf("plain text ending in '.' is not a pickle stream")
	}
	if !isPickleStream([]byte("\x80\x02q.")) {
		t.Fatalf("protocol-2 stream with a BINPUT opcode must match")
	}
	if isPickleStream([]byte("\x80\x02z.")) {
		t.Fatalf("protocol-2 stream with a non-opcode must not match")
	}
	if !isPickleStream([]byte("(dp0.")) {
		t.Fatalf("protocol-0 dict prefix must match")
	}
	if isPickleStream([]byte("abc")) {
		t.Fatalf("short input without STOP must not match")
	}
}

func TestIsPickleOpcodeEdges(t *testing.T) {
	if !isPickleOpcode('c') || !isPickleOpcode(0x95) || !isPickleOpcode('K') {
		t.Fatalf("known opcodes must match")
	}
	if isPickleOpcode('z') || isPickleOpcode(0x00) {
		t.Fatalf("unknown bytes must not match")
	}
}

func TestEndpointTemplateEdges(t *testing.T) {
	if got := endpointTemplate("://bad url"); got != "/" {
		t.Fatalf("unparseable = %q, want /", got)
	}
	if got := endpointTemplate("https://api.example.test/v1/docs/550e8400-e29b-41d4-a716-446655440000"); got != "https://api.example.test/v1/docs/{id}" {
		t.Fatalf("uuid fold = %q", got)
	}
	if got := endpointTemplate("/v1/docs/123"); got != "/v1/docs/{id}" {
		t.Fatalf("relative numeric fold = %q", got)
	}
}
