package coverage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// Mirrors tests/test_coverage.py case for case.

func spec() map[string]any {
	return map[string]any{
		"openapi": "3.0.1",
		"info":    map[string]any{"title": "mini", "version": "1"},
		"paths": map[string]any{
			"/identity/api/auth/login": map[string]any{
				"post": map[string]any{"operationId": "login"},
			},
			"/identity/api/v2/user/dashboard": map[string]any{
				"get": map[string]any{"operationId": "dashboard"},
			},
			"/workshop/api/shop/orders/{orderId}": map[string]any{
				"get": map[string]any{},
				"put": map[string]any{},
			},
			"/workshop/api/shop/orders/all": map[string]any{
				"get": map[string]any{"operationId": "allOrders"},
			},
		},
	}
}

func exchange(label, method, url string) models.Exchange {
	return models.Exchange{IdentityLabel: label, Method: method, URL: url, Status: 200}
}

func TestSpecOperationsSortedWithIDs(t *testing.T) {
	ops := SpecOperations(spec())
	got := [][2]string{}
	for _, op := range ops {
		got = append(got, [2]string{op.Method, op.Path})
	}
	want := [][2]string{
		{"POST", "/identity/api/auth/login"},
		{"GET", "/identity/api/v2/user/dashboard"},
		{"GET", "/workshop/api/shop/orders/all"},
		{"GET", "/workshop/api/shop/orders/{orderId}"},
		{"PUT", "/workshop/api/shop/orders/{orderId}"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ops = %v, want %v", got, want)
	}
	if ops[0].OperationID != "login" {
		t.Fatalf("ops[0].operation_id = %q, want login", ops[0].OperationID)
	}
	if ops[3].OperationID != "" {
		t.Fatalf("ops[3].operation_id = %q, want empty", ops[3].OperationID)
	}
}

func TestOperationForURLMatchesTemplateParams(t *testing.T) {
	ops := SpecOperations(spec())
	op := OperationForURL(ops, "get", "http://127.0.0.1:8888/workshop/api/shop/orders/42?x=1")
	if op == nil {
		t.Fatal("no match, want /workshop/api/shop/orders/{orderId}")
	}
	if op.Path != "/workshop/api/shop/orders/{orderId}" {
		t.Fatalf("path = %q", op.Path)
	}
	if op.Method != "GET" {
		t.Fatalf("method = %q, want GET", op.Method)
	}
}

func TestOperationForURLPrefersLiteralOverParameterised(t *testing.T) {
	ops := SpecOperations(spec())
	op := OperationForURL(ops, "GET", "http://127.0.0.1:8888/workshop/api/shop/orders/all")
	if op == nil {
		t.Fatal("no match, want allOrders")
	}
	if op.OperationID != "allOrders" {
		t.Fatalf("operation_id = %q, want allOrders", op.OperationID)
	}
}

func TestOperationForURLNoMatch(t *testing.T) {
	ops := SpecOperations(spec())
	if op := OperationForURL(ops, "GET", "http://127.0.0.1:8888/nope"); op != nil {
		t.Fatalf("matched %v, want nil", op)
	}
	if op := OperationForURL(ops, "DELETE", "http://127.0.0.1:8888/workshop/api/shop/orders/42"); op != nil {
		t.Fatalf("matched %v, want nil", op)
	}
	if op := OperationForURL(ops, "GET", "http://127.0.0.1:8888/workshop/api/shop/orders/42/extra"); op != nil {
		t.Fatalf("matched %v, want nil", op)
	}
}

func TestCoverageReportByIdentity(t *testing.T) {
	ops := SpecOperations(spec())
	exchanges := []models.Exchange{
		exchange("alice", "POST", "http://127.0.0.1:8888/identity/api/auth/login"),
		exchange("bob", "POST", "http://127.0.0.1:8888/identity/api/auth/login"),
		exchange("alice", "GET", "http://127.0.0.1:8888/workshop/api/shop/orders/7"),
		exchange("alice", "GET", "http://127.0.0.1:8888/undeclared/path"),
	}
	report := map[[2]string]models.OperationCoverage{}
	for _, e := range CoverageReport(ops, exchanges) {
		report[[2]string{e.Operation.Method, e.Operation.Path}] = e
	}
	login := report[[2]string{"POST", "/identity/api/auth/login"}]
	if !reflect.DeepEqual(login.CoveredBy, []string{"alice", "bob"}) {
		t.Fatalf("login covered_by = %v, want [alice bob]", login.CoveredBy)
	}
	if login.Hits != 2 {
		t.Fatalf("login hits = %d, want 2", login.Hits)
	}
	order := report[[2]string{"GET", "/workshop/api/shop/orders/{orderId}"}]
	if !reflect.DeepEqual(order.CoveredBy, []string{"alice"}) {
		t.Fatalf("order covered_by = %v, want [alice]", order.CoveredBy)
	}
	if order.Hits != 1 {
		t.Fatalf("order hits = %d, want 1", order.Hits)
	}
	dash := report[[2]string{"GET", "/identity/api/v2/user/dashboard"}]
	if len(dash.CoveredBy) != 0 {
		t.Fatalf("dashboard covered_by = %v, want []", dash.CoveredBy)
	}
	if dash.Hits != 0 {
		t.Fatalf("dashboard hits = %d, want 0", dash.Hits)
	}
}

func TestUncoveredOperations(t *testing.T) {
	ops := SpecOperations(spec())
	exchanges := []models.Exchange{
		exchange("alice", "POST", "http://127.0.0.1:8888/identity/api/auth/login"),
	}
	uncovered := map[[2]string]bool{}
	for _, op := range UncoveredOperations(ops, exchanges) {
		uncovered[[2]string{op.Method, op.Path}] = true
	}
	if uncovered[[2]string{"POST", "/identity/api/auth/login"}] {
		t.Fatal("login is covered but listed uncovered")
	}
	if !uncovered[[2]string{"GET", "/identity/api/v2/user/dashboard"}] {
		t.Fatal("dashboard is uncovered but not listed")
	}
	if len(uncovered) != 4 {
		t.Fatalf("uncovered = %d, want 4", len(uncovered))
	}
}

func TestLoadSpecJSONAndRejectsNonSpec(t *testing.T) {
	good := filepath.Join(t.TempDir(), "spec.json")
	raw, err := json.Marshal(spec())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSpec(good)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	info, ok := loaded["info"].(map[string]any)
	if !ok || info["title"] != "mini" {
		t.Fatalf("info = %v, want title mini", loaded["info"])
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"hello": "world"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpec(bad); err == nil {
		t.Fatal("expected an error for a non-spec file")
	}
}
