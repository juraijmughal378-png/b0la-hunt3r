package notificationguard

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func covExchange(identity, method string, status int, rawURL, body string) models.Exchange {
	return models.Exchange{IdentityLabel: identity, Method: method,
		Status: status, URL: rawURL, ResponseBody: body}
}

const covBody = `<script>Notification.requestPermission()</script>`

func TestCoverageStatusFilterBoundaries(t *testing.T) {
	var exchanges []models.Exchange
	for _, status := range []int{0, 100, 199, 300, 404, 500} {
		exchanges = append(exchanges, covExchange("alice", "GET", status,
			"http://app.example.test/alerts", covBody))
	}
	if entries := Analyze(exchanges); len(entries) != 0 {
		t.Fatalf("non-2xx entries = %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		covExchange("bob", "GET", 299, "http://app.example.test/alerts", covBody),
		covExchange("alice", "GET", 201, "http://app.example.test/alerts", covBody),
		covExchange("alice", "GET", 201, "http://app.example.test/alerts", covBody),
	})
	e := verdicts(entries)[VerdictInsecureContext]
	if e.Hits != 3 || !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{201, 299}) {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageEmptyMalformedInputs(t *testing.T) {
	if entries := Analyze(nil); entries == nil || len(entries) != 0 {
		t.Fatalf("Analyze(nil) = %#v", entries)
	}
	cases := map[string][]models.Exchange{
		"empty body":   {page("https://app.example.test/alerts", "")},
		"word only":    {page("https://app.example.test/alerts", `<p>notification</p>`)},
		"no paren":     {page("https://app.example.test/alerts", `<script>Notification.requestPermission</script>`)},
		"relative URL": {page("/alerts", covBody)},
		"hostless URL": {page("alerts", covBody)},
		"bad URL":      {page("https://exa mple.test/alerts", covBody)},
		"control URL":  {page("https://app.example.test/aler\x7fts", covBody)},
	}
	for name, exchanges := range cases {
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("%s: entries = %+v", name, entries)
		}
	}
}

func TestCoverageOversizeBodyTruncation(t *testing.T) {
	late := strings.Repeat("x", maxBodyScan) + covBody
	if entries := Analyze([]models.Exchange{
		page("https://app.example.test/alerts", late),
	}); len(entries) != 0 {
		t.Fatalf("late entries = %+v", entries)
	}
	body := covBody + strings.Repeat("x", maxBodyScan) + covBody
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/alerts", body),
	})
	if e := verdicts(entries)[VerdictRequestPermission]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageSchemeAndLoopbackMatrix(t *testing.T) {
	cases := []struct {
		rawURL string
		loud   bool
	}{
		{"https://app.example.test/alerts", false},
		{"http://app.example.test/alerts", true},
		{"http://localhost/alerts", false},
		{"http://localhost:8080/alerts", false},
		{"http://app.localhost/alerts", false},
		{"http://127.0.0.1/alerts", false},
		{"http://[::1]/alerts", false},
		// Wave 8: browsers treat the whole 127/8 range as
		// potentially trustworthy, so this is quiet (the
		// earlier pin had it loud).
		{"http://127.0.0.2/alerts", false},
		{"http://localhost.evil.example.test/alerts", true},
	}
	for _, tc := range cases {
		entries := Analyze([]models.Exchange{page(tc.rawURL, covBody)})
		if len(entries) != 1 || entries[0].Loud != tc.loud {
			t.Fatalf("%s entries = %+v, want loud=%v", tc.rawURL, entries, tc.loud)
		}
	}
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST": true, "127.0.0.1": true,
		"::1": true, "a.localhost": true, "example.test": false,
		"": false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Fatalf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestCoverageCallShapesAndSpacing(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/alerts",
			`<script>window.Notification . requestPermission ();`+
				`new window.Notification("Hi");`+
				`registration.showNotification("Hi")</script>`),
	})
	by := verdicts(entries)
	if e := by[VerdictRequestPermission]; e.Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	e := by[VerdictShow]
	if e.Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	want := []string{"Notification:construct", "service-worker:showNotification"}
	if !reflect.DeepEqual(e.Shapes, want) {
		t.Fatalf("shapes = %v, want %v", e.Shapes, want)
	}
}

func TestCoverageSortLoudFirstMethodVerdict(t *testing.T) {
	entries := Analyze([]models.Exchange{
		covExchange("alice", "POST", 200, "https://app.example.test/zeta",
			`<script>new Notification("Hi")</script>`),
		covExchange("alice", "GET", 200, "http://app.example.test/alpha", covBody),
		covExchange("alice", "GET", 200, "https://app.example.test/alpha", covBody),
	})
	if len(entries) != 3 || !entries[0].Loud || entries[1].Loud ||
		entries[2].Loud || entries[2].Method != "POST" {
		t.Fatalf("entries = %+v", entries)
	}
	entries = Analyze([]models.Exchange{
		covExchange("alice", " get ", 200, "https://app.example.test/alerts", covBody),
		covExchange("bob", "GET", 200, "https://app.example.test/alerts", covBody),
	})
	if len(entries) != 1 || entries[0].Method != "GET" || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestCoverageRootTemplateAndDetailVariants(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test", covBody),
	})
	if e := verdicts(entries)[VerdictRequestPermission]; e.Template != "/" {
		t.Fatalf("entries = %+v", entries)
	}
	base := Entry{Template: "/alerts", Method: "GET",
		Identities: []string{"alice", "bob"}, Hits: 3,
		Statuses: []int{200, 201}, Shapes: []string{"Notification:requestPermission"}}
	wantSub := map[string]string{
		VerdictInsecureContext:   "plain http",
		VerdictRequestPermission: "asks for notification permission",
		VerdictShow:              "shows a notification",
	}
	for verdict, sub := range wantSub {
		e := base
		e.Verdict = verdict
		d := e.Detail()
		for _, frag := range []string{"GET /alerts", "3 hit(s)",
			"alice, bob", "[200 201]", sub} {
			if !strings.Contains(d, frag) {
				t.Fatalf("%s detail %q missing %q", verdict, d, frag)
			}
		}
	}
	if d := (Entry{}).Detail(); !strings.Contains(d, "shows a notification") {
		t.Fatalf("zero detail = %q", d)
	}
}

func TestCoverageTemplateOfEdges(t *testing.T) {
	cases := map[string]string{
		"":                                    "/",
		"https://app.example.test":            "/",
		"https://app.example.test/":           "/",
		"://bad-url":                          "/",
		"https://app.example.test/alerts?x=1": "/alerts",
		"https://app.example.test//alerts//":  "/alerts",
		"https://app.example.test/alerts;jsessionid=abc":                             "/alerts",
		"https://app.example.test/;jsessionid=abc/alerts":                            "/alerts",
		"https://app.example.test/;jsessionid=abc":                                   "/",
		"https://app.example.test/users/42/alerts":                                   "/users/{id}/alerts",
		"https://app.example.test/users/550e8400-e29b-41d4-a716-446655440000/alerts": "/users/{id}/alerts",
		"https://app.example.test/users/507f1f77bcf86cd799439011/alerts":             "/users/{id}/alerts",
		"https://app.example.test/users/gggggggggggggggggggggggg/alerts":             "/users/gggggggggggggggggggggggg/alerts",
		"https://app.example.test/users/507f1f77bcf86cd79943901/alerts":              "/users/{id}/alerts",
	}
	for raw, want := range cases {
		if got := templateOf(raw); got != want {
			t.Fatalf("templateOf(%q) = %q, want %q", raw, got, want)
		}
	}
	if isAllDigits("") || !isAllDigits("007") || isAllDigits("07a") {
		t.Fatalf("isAllDigits edge mismatch")
	}
	if isIDShaped("") || isIDShaped("12a") ||
		!isIDShaped("550e8400-e29b-41d4-a716-446655440000") ||
		isIDShaped("550e8400xe29b-41d4-a716-446655440000") {
		t.Fatalf("isIDShaped edge mismatch")
	}
}
