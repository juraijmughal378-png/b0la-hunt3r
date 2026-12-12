package soapguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "POST", svc, 200,
		soapReq("DeleteUser", ""), soapReq("DeleteUserResponse", ""))
	f.Add("bob", "GET", svc+"?wsdl", 200, "", wsdlDoc)
	f.Add("alice", "POST", svc, 500, soapReq("Ping", ""),
		`<soap:Envelope><soap:Body><soap:Fault><faultstring>SQLException in /var/app</faultstring></soap:Fault></soap:Body></soap:Envelope>`)
	f.Add("alice", "POST", svc, 200, `<html/>`, `{"ok":true}`)
	f.Fuzz(func(t *testing.T, identity, method, url string, status int, reqBody, respBody string) {
		if status < 100 || status > 599 {
			return
		}
		entries := Analyze([]models.Exchange{{
			IdentityLabel: identity, Method: method, URL: url,
			Status: status, RequestBody: reqBody, ResponseBody: respBody,
		}})
		for _, e := range entries {
			// Operation is a validated local name only;
			// fault categories come from the fixed set;
			// templates never echo the raw URL.
			if e.Operation != cleanOperation(e.Operation) {
				t.Fatalf("unvalidated operation recorded: %q", e.Operation)
			}
			for _, c := range e.FaultCategories {
				switch c {
				case "exception", "sql", "stack", "path":
				default:
					t.Fatalf("unknown fault category %q", c)
				}
			}
			if e.Template == url && url != "" && strings.Contains(url, "?") {
				t.Fatalf("template echoed raw URL: %q", url)
			}
			if e.Loud != loudVerdict(e.Verdict) {
				t.Fatalf("loud flag inconsistent: %+v", e)
			}
			if e.Hits < 1 || len(e.Identities) == 0 || len(e.Statuses) == 0 {
				t.Fatalf("degenerate entry: %+v", e)
			}
			_ = e.Detail()
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: "alice", Method: "POST",
			URL:          fmt.Sprintf("https://api.example.test/services/%d/UserService", i),
			Status:       200,
			RequestBody:  soapReq("GetUser", ""),
			ResponseBody: soapReq("GetUserResponse", ""),
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
