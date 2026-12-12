package grpcguard

import (
	"fmt"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func FuzzAnalyze(f *testing.F) {
	f.Add("alice", "POST", "https://api.example.test/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", 200, "application/grpc", true)
	f.Add("bob", "POST", "http://api.example.test/shop.v1.UserService/DeleteUser", 200, "", false)
	f.Add("alice", "GET", "https://api.example.test/v1/orders", 200, "application/json", false)
	f.Add("alice", "POST", "https://api.example.test/pkg.Svc/GetUser", 500, "application/grpc+proto", true)
	f.Fuzz(func(t *testing.T, identity, method, url string, status int, contentType string, grpcMessage bool) {
		if status < 100 || status > 599 {
			return
		}
		e := models.Exchange{
			IdentityLabel: identity, Method: method, URL: url, Status: status,
			RequestHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: contentType},
			},
		}
		if grpcMessage {
			e.ResponseHeaders = []models.HeaderRecord{
				{Name: "grpc-message", Present: true, Value: "secret-internal-detail"},
			}
		}
		entries := Analyze([]models.Exchange{e})
		for _, en := range entries {
			// No verdict may ever carry a raw header value:
			// the grpc-message text and the content type
			// stay out of templates and details.
			if strings.Contains(en.Detail(), "secret-internal-detail") ||
				strings.Contains(en.Template, "secret-internal-detail") {
				t.Fatalf("grpc-message value leaked: %+v", en)
			}
			if en.Hits < 1 || len(en.Statuses) == 0 {
				t.Fatalf("entry without hits/statuses: %+v", en)
			}
			switch en.Verdict {
			case VerdictReflection, VerdictSensitive, VerdictPlaintext:
				if !en.Loud {
					t.Fatalf("loud verdict not loud: %+v", en)
				}
			case VerdictMethod, VerdictError:
				if en.Loud {
					t.Fatalf("quiet verdict loud: %+v", en)
				}
			default:
				t.Fatalf("unknown verdict %q", en.Verdict)
			}
			// Served verdicts only on 2xx; error detail is
			// the one exception.
			if en.Verdict != VerdictError && (status < 200 || status > 299) {
				t.Fatalf("served verdict %q on status %d", en.Verdict, status)
			}
		}
	})
}

func BenchmarkAnalyze(b *testing.B) {
	exchanges := make([]models.Exchange, 0, 1000)
	methods := []string{"GetUser", "ListUsers", "DeleteUser", "ExportData", "Check"}
	for i := 0; i < 1000; i++ {
		exchanges = append(exchanges, models.Exchange{
			IdentityLabel: fmt.Sprintf("user%d", i%3),
			Method:        "POST",
			URL: fmt.Sprintf("https://api.example.test/shop.v1.UserService/%s",
				methods[i%len(methods)]),
			Status: 200,
			RequestHeaders: []models.HeaderRecord{
				{Name: "content-type", Present: true, Value: "application/grpc"},
			},
		})
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = Analyze(exchanges)
	}
}
