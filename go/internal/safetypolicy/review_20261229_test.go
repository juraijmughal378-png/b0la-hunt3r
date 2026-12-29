package safetypolicy

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-29 lane S3: matrix parameters ride in
// the URL path (/items;token=...), so they land in logs
// and history exactly like query parameters — but only
// the query, fragment and userinfo were scanned, and
// the classic session-id matrix names (jsessionid and
// friends) were not sensitive names at all. A secret
// could move cross-host in a matrix parameter unseen.
func TestReview20261229MatrixSecretInURL(t *testing.T) {
	fake := strings.Join([]string{"fake", "matrix", "value", "29"}, "-")
	out := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items;token="+fake, 200, ""),
		ex("alice", "GET", "https://api.test/items;jsessionid="+fake, 200, ""),
	}, []string{"api.test"})
	if got := verdicts(out)[VerdictSecretInURL]; len(got) != 2 {
		t.Errorf("matrix secrets: want 2 secret_in_url entries, got %+v", out)
	}
	for _, e := range out {
		if strings.Contains(e.Subject+e.Detail(), fake) {
			t.Errorf("matrix secret value leaked: %+v", e)
		}
	}
	// The same matrix value on a second host is the
	// credential-cross-host shape too.
	out = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items;token="+fake, 200, ""),
		ex("alice", "GET", "https://other.test/items;token="+fake, 200, ""),
	}, []string{"api.test", "other.test"})
	if len(verdicts(out)[VerdictCredentialCrossHost]) != 1 {
		t.Errorf("matrix secret cross-host: want 1 credential_cross_host, got %+v", out)
	}
	// Positive controls: a benign matrix parameter stays
	// quiet, and the plain query spelling still flags.
	out = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items;view=full", 200, ""),
	}, []string{"api.test"})
	if len(out) != 0 {
		t.Errorf("benign matrix parameter flagged: %+v", out)
	}
	out = Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.test/items?token="+fake, 200, ""),
	}, []string{"api.test"})
	if len(verdicts(out)[VerdictSecretInURL]) != 1 {
		t.Errorf("query secret positive control: got %+v", out)
	}
}

// Review 2026-12-29 lane S3: the fragment is never sent
// to the server, so an idempotency key spelled only in
// the fragment protects nothing — yet it suppressed the
// unsafe-write verdict for a succeeded POST, exactly
// the replay hazard the verdict exists to name. The
// redirect and method-override scans already exclude
// the fragment; the idempotency scan did not.
func TestReview20261229FragmentIdempotencyDoesNotSuppress(t *testing.T) {
	key := strings.Join([]string{"fake", "idem", "key", "29"}, "-")
	out := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.test/orders#idempotency_key="+key, 200, ""),
	}, []string{"api.test"})
	if len(verdicts(out)[VerdictUnsafeWrite]) != 1 {
		t.Errorf("fragment-only idempotency key suppressed unsafe write: %+v", out)
	}
	// Positive controls: a key the server actually sees
	// (query or body) still quiets the verdict.
	for _, exchange := range []models.Exchange{
		ex("alice", "POST", "https://api.test/orders?idempotency_key="+key, 200, ""),
		ex("alice", "POST", "https://api.test/orders", 200, "idempotency_key="+key),
	} {
		out = Analyze([]models.Exchange{exchange}, []string{"api.test"})
		if len(verdicts(out)[VerdictUnsafeWrite]) != 0 {
			t.Errorf("server-visible idempotency key not honoured: %+v", out)
		}
	}
}
