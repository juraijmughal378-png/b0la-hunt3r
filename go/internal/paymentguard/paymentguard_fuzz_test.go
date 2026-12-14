package paymentguard

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// FuzzAnalyze: arbitrary recorded traffic must never panic
// the inventory and must keep verdicts in the known set.
func FuzzAnalyze(f *testing.F) {
	f.Add("http://shop.example.test/checkout",
		`<script>new PaymentRequest([{supportedMethods: "basic-card"}], {total: {label: "Sample order", amount: {currency: "USD", value: "10.00"}}})</script>`, 200)
	f.Add("https://shop.example.test/checkout",
		`<script>new PaymentRequest([{supportedMethods: "https://pay.example.test/pay"}], {total: {label: "Sample order", amount: {currency: "USD", value: "10.00"}}})</script>`, 200)
	f.Add("https://shop.example.test/checkout",
		`<script>new PaymentRequest([{supportedMethods: "basic-card"}], {total: {label: "Sample order", amount: {currency: "USD", value: "10.00"}}})</script>`, 200)
	f.Fuzz(func(t *testing.T, rawURL, body string, status int) {
		entries := Analyze([]models.Exchange{
			{IdentityLabel: "alice", Method: "GET", URL: rawURL,
				ResponseBody: body, Status: status},
		})
		known := map[string]bool{
			VerdictInsecureContext:    true,
			VerdictCrossOriginHandler: true,
			VerdictSameOriginHandler:  true,
			VerdictBasicCard:          true,
			VerdictConstruct:          true,
			VerdictCapabilityCheck:    true,
		}
		for _, e := range entries {
			if !known[e.Verdict] {
				t.Fatalf("unknown verdict %q", e.Verdict)
			}
			_ = e.Detail()
		}
	})
}
