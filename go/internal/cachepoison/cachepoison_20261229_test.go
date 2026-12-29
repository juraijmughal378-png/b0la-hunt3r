package cachepoison

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 lane K: client-IP and identity headers are
// classic unkeyed inputs (X-Custom-IP-Authorization,
// X-Real-IP, True-Client-IP, CF-Connecting-IP,
// X-Remote-User, ...): origins build per-user or
// per-region content from them while caches key on
// path+host, but none were in the unkeyed list.
func TestLaneKIPIdentityUnkeyedHeaders20261229(t *testing.T) {
	pub := []models.HeaderRecord{
		{Name: "cache-control", Present: true, Value: "public, max-age=300"},
	}
	for _, h := range []string{
		"x-custom-ip-authorization", "x-real-ip", "x-client-ip",
		"true-client-ip", "cf-connecting-ip", "x-cluster-client-ip",
		"fastly-client-ip", "x-remote-user", "x-auth-user",
		"x-forwarded-user",
	} {
		es := Analyze([]models.Exchange{{
			IdentityLabel: "alice", Method: "GET",
			URL: "https://app.example.test/page", Status: 200,
			RequestHeaders:  []models.HeaderRecord{{Name: h, Present: true}},
			ResponseHeaders: pub,
			ResponseBody:    "hello",
		}})
		found := false
		for _, e := range es {
			if e.Verdict == VerdictUnkeyedCacheable && e.Loud {
				found = true
			}
		}
		if !found {
			t.Errorf("header %s: got %v, want loud %s", h, es, VerdictUnkeyedCacheable)
		}
	}
	// Positive controls: an unrelated custom header is not
	// unkeyed input, and a covering Vary keeps the shape
	// quiet.
	es := Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/page", Status: 200,
		RequestHeaders:  []models.HeaderRecord{{Name: "x-custom-header", Present: true}},
		ResponseHeaders: pub,
		ResponseBody:    "hello",
	}})
	if len(es) != 0 {
		t.Errorf("x-custom-header: got %v, want none", es)
	}
	es = Analyze([]models.Exchange{{
		IdentityLabel: "alice", Method: "GET",
		URL: "https://app.example.test/page", Status: 200,
		RequestHeaders: []models.HeaderRecord{{Name: "x-real-ip", Present: true}},
		ResponseHeaders: []models.HeaderRecord{
			{Name: "cache-control", Present: true, Value: "public, max-age=300"},
			{Name: "vary", Present: true, Value: "X-Real-IP"},
		},
		ResponseBody: "hello",
	}})
	for _, e := range es {
		if e.Verdict == VerdictUnkeyedCacheable {
			t.Errorf("vary-covered x-real-ip: got %v, want no loud entry", es)
		}
	}
}
