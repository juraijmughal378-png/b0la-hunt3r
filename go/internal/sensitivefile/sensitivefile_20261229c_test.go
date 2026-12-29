package sensitivefile

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// 2026-12-29 third pass (vocabulary): more canonical
// credential stores — a bare kubeconfig (cluster tokens),
// a Bitcoin wallet.dat, an OpenVPN client profile (.ovpn,
// keys inline by design) and Composer's auth.json — are
// the same disclosure class as the stores already named.
func TestSensitivefile20261229cCredentialStores(t *testing.T) {
	for _, tc := range []struct{ path, kind string }{
		{"/kubeconfig", KindCredentials},
		{"/.kube/kubeconfig", KindCredentials},
		{"/wallet.dat", KindCredentials},
		{"/client.ovpn", KindCredentials},
		{"/auth.json", KindCredentials},
	} {
		entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+tc.path, 200)})
		if len(entries) != 1 || entries[0].Kind != tc.kind || entries[0].Verdict != VerdictServed {
			t.Errorf("%s: entries=%+v, want one served %s", tc.path, entries, tc.kind)
		}
	}
	// Positive control: a named file already covered still flags.
	entries := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test/.env", 200)})
	if len(entries) != 1 || entries[0].Verdict != VerdictServed {
		t.Errorf("control: entries=%+v, want served", entries)
	}
	// Near-misses and shareable templates stay ordinary.
	for _, p := range []string{
		"/kubeconfig.example", "/mykubeconfig", "/wallet.txt",
		"/ovpn-guide.html", "/auth.json.example", "/oauth.json",
	} {
		if got := Analyze([]models.Exchange{ex("alice", "GET", "https://lab.test"+p, 200)}); len(got) != 0 {
			t.Errorf("control %s: entries=%+v, want none", p, got)
		}
	}
}
