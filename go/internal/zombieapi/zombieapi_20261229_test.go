package zombieapi

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29: tenant-per-subdomain hosts that were missing from
// the registrable-domain rule pooled unrelated tenants into one
// family: v1 on one Shopify shop (<shop>.myshopify.com) beside
// v2 on another, and v1/v2 on two different Lambda function
// URLs (<id>.lambda-url.<region>.on.aws), fabricated an
// old-version verdict across services that share nothing.
func Test20261229TenantHostsNotPooled(t *testing.T) {
	for _, pair := range [][2]string{
		{"https://alice-shop.myshopify.com/v1/users",
			"https://bob-shop.myshopify.com/v2/users"},
		{"https://aaaa1111.lambda-url.us-east-1.on.aws/v1/users",
			"https://bbbb2222.lambda-url.us-east-1.on.aws/v2/users"},
	} {
		entries := Analyze([]models.Exchange{
			ex("alice", "GET", pair[0], 200, `{}`),
			ex("alice", "GET", pair[1], 200, `{}`),
		})
		if len(entries) != 0 {
			t.Errorf("%s + %s: %+v, want no cross-tenant verdict",
				pair[0], pair[1], entries)
		}
	}
	// Positive controls: the same tenant/host serving v1 beside
	// v2 is still old-version sprawl, and a staging subdomain of
	// the same shop is still non-production sprawl.
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://alice-shop.myshopify.com/v1/users", 200, `{}`),
		ex("alice", "GET", "https://alice-shop.myshopify.com/v2/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Errorf("same shop v1+v2: %+v, want old-version verdict", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://aaaa1111.lambda-url.us-east-1.on.aws/v1/users", 200, `{}`),
		ex("alice", "GET", "https://aaaa1111.lambda-url.us-east-1.on.aws/v2/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictOldVersionServed {
		t.Errorf("same lambda-url v1+v2: %+v, want old-version verdict", entries)
	}
	entries = Analyze([]models.Exchange{
		ex("alice", "GET", "https://staging.alice-shop.myshopify.com/users", 200, `{}`),
		ex("alice", "GET", "https://alice-shop.myshopify.com/users", 200, `{}`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictNonProdHost {
		t.Errorf("same shop staging sprawl: %+v, want non-prod verdict", entries)
	}
}
