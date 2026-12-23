package crawl

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// Lane P (2026-12-23): a long token carried as one path (or
// hash-route fragment) segment must not survive in an error
// just because the error embeds the segment alone, without
// the whole path. Short ordinary segments stay readable.
func TestLanePSeedErrorScrubsTokenSegments(t *testing.T) {
	seed := "http://127.0.0.1/reset/abc123token456?next=/users"
	for _, leak := range []string{"abc123token456"} {
		err := seedError("alice", seed,
			errors.New("redirect to "+leak+" failed"))
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("seedError leaks path segment %q: %q", leak, err.Error())
		}
		err = seedError("alice", seed, &url.Error{
			Op: "Get", URL: seed,
			Err: errors.New("redirect to " + leak + " failed"),
		})
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("seedError (url.Error) leaks path segment %q: %q",
				leak, err.Error())
		}
	}
	hashSeed := "http://127.0.0.1/app#/reset/abc123token456"
	err := seedError("alice", hashSeed,
		errors.New("redirect to abc123token456 failed"))
	if strings.Contains(err.Error(), "abc123token456") {
		t.Fatalf("seedError leaks fragment segment: %q", err.Error())
	}
	// Encoded spelling of a segment token is scrubbed too.
	encSeed := "http://127.0.0.1/reset/abc%20token4567"
	err = seedError("alice", encSeed,
		errors.New("failed near abc token4567 end"))
	if strings.Contains(err.Error(), "abc token4567") {
		t.Fatalf("seedError leaks decoded segment: %q", err.Error())
	}
	// Ordinary short segments are not redacted out of
	// diagnostics.
	err = seedError("alice", "http://127.0.0.1/api/users",
		errors.New("users endpoint refused"))
	if !strings.Contains(err.Error(), "users endpoint refused") {
		t.Fatalf("seedError over-redacted ordinary words: %q", err.Error())
	}
}
