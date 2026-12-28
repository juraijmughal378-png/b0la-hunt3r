package displaymediaguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Review 2026-12-28b follow-up gaps: aggregation pooled
// origins, a secret-shaped identity label printed
// verbatim, a hand-built Entry leaked through Detail,
// and frame/repeated qualifiers that reach the same
// Screen Capture API were missed.
func TestReview20261228bOriginSecretDetailQualifiers(t *testing.T) {
	body := "<script>" + w25Call + "</script>"
	mk := func(label, rawURL string) models.Exchange {
		return models.Exchange{IdentityLabel: label, Method: "GET",
			Status: 200, URL: rawURL, ResponseBody: body}
	}
	entries := Analyze([]models.Exchange{
		mk("alice", "https://a.example.test/dashboard"),
		mk("bob", "https://b.example.test/dashboard"),
	})
	if len(entries) != 2 {
		t.Fatalf("origin pooling: %+v, want 2 entries", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || len(e.Identities) != 1 {
			t.Errorf("pooled entry: %+v, want 1 hit / 1 identity", e)
		}
	}
	entries = Analyze([]models.Exchange{
		mk("alice", "https://APP.example.test.:443/dashboard"),
		mk("", "https://app.example.test/dashboard"),
		mk("  ", "https://app.example.test/dashboard"),
	})
	if len(entries) != 1 || entries[0].Hits != 3 ||
		len(entries[0].Identities) != 1 || entries[0].Identities[0] != "alice" {
		t.Fatalf("same-origin control: %+v", entries)
	}
	const secret = "sk_live_supersecretvalue123"
	entries = Analyze([]models.Exchange{
		mk(secret, "https://app.example.test/dashboard"),
		mk("whsec_anothersecretvalue456", "https://app.example.test/dashboard"),
		mk("alice,bob", "https://app.example.test/dashboard"),
		mk("alice@example.test", "https://app.example.test/dashboard"),
	})
	if len(entries) != 1 || len(entries[0].Identities) != 4 {
		t.Fatalf("secret labels: %+v, want 1 entry / 4 redacted identities", entries)
	}
	joined := strings.Join(entries[0].Identities, " ") + entries[0].Detail()
	for _, leak := range []string{secret, "whsec_anothersecretvalue456",
		"alice,bob", "alice@example.test"} {
		if strings.Contains(joined, leak) {
			t.Errorf("secret label leaked %q: %s", leak, joined)
		}
	}
	hand := Entry{Template: "/x/" + secret + "/alice@example.test",
		Method: "GET\n" + secret, Verdict: VerdictCapture, Hits: -3,
		Identities: []string{secret, "alice", "alice", ""},
		Statuses:   []int{200, 200, 999, -1},
		Shapes:     []string{"getDisplayMedia\n" + secret, "getDisplayMedia"}}
	d := hand.Detail()
	if strings.Contains(d, secret) || strings.Contains(d, "alice@example.test") ||
		strings.Contains(d, "\n") || strings.Contains(d, "-3") ||
		strings.Contains(d, "999") || !strings.Contains(d, "alice") {
		t.Errorf("hand-built Detail leaked/overclaimed: %q", d)
	}
	for _, code := range []string{
		"top.navigator.mediaDevices.getDisplayMedia({})",
		"parent.navigator.mediaDevices.getDisplayMedia({})",
		"frames.navigator.mediaDevices.getDisplayMedia({})",
		"frames[0].navigator.mediaDevices.getDisplayMedia({})",
		"opener.navigator.mediaDevices.getDisplayMedia({})",
		"window[0].navigator.mediaDevices.getDisplayMedia({})",
		"window.window.navigator.mediaDevices.getDisplayMedia({})",
		"window.top.navigator.mediaDevices.getDisplayMedia({})",
		"const md = top.navigator.mediaDevices; md.getDisplayMedia({})",
		"'getDisplayMedia' in top.navigator.mediaDevices",
	} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); got[VerdictCapture] != 1 || len(got) != 1 {
			t.Errorf("frame qualifier %q: %v, want one capture", code, got)
		}
	}
	if got := w25Verdicts("<script>"+w25Call+"</script>", w25HTTPS); got[VerdictCapture] != 1 {
		t.Errorf("positive control: %v", got)
	}
	for _, code := range []string{
		"foo.top.navigator.mediaDevices.getDisplayMedia({})",
		"mytop.navigator.mediaDevices.getDisplayMedia({})",
		"foo.frames[0].navigator.mediaDevices.getDisplayMedia({})",
		"foo[0].navigator.mediaDevices.getDisplayMedia({})",
	} {
		if got := w25Verdicts("<script>"+code+"</script>", w25HTTPS); len(got) != 0 {
			t.Errorf("lookalike %q: %v, want none", code, got)
		}
	}
}
