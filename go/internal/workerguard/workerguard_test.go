package workerguard

import (
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func verdicts(entries []Entry) map[string]Entry {
	out := map[string]Entry{}
	for _, e := range entries {
		out[e.Verdict] = e
	}
	return out
}

func page(url, body string) models.Exchange {
	return models.Exchange{IdentityLabel: "alice", Method: "GET", Status: 200,
		URL: url, ResponseBody: body}
}

func TestHTTPWorkerLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script>const w = new Worker("http://app.example.test/w.js");</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictHTTPScript ||
		!entries[0].Loud || entries[0].Hits != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Shapes[0] != "worker:http" {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	if strings.Contains(entries[0].Detail(), "app.example.test") {
		t.Fatalf("detail leaks host: %s", entries[0].Detail())
	}
}

func TestCrossOriginSharedWorkerLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script>new SharedWorker('https://cdn.other.test/sw.js');</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictCrossOriginScript ||
		!entries[0].Loud || entries[0].Shapes[0] != "sharedworker:cross-origin" {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestHTTPAndCrossOriginBothLoud(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script>new Worker("http://cdn.other.test/w.js");</script>`),
	})
	by := verdicts(entries)
	if len(entries) != 2 || !by[VerdictHTTPScript].Loud ||
		!by[VerdictCrossOriginScript].Loud {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestBlobDataAndCreateObjectURLQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script>new Worker("blob:https://app.example.test/1234");`+
				`new Worker('data:text/javascript,secretcode');`+
				`new SharedWorker(URL.createObjectURL(new Blob(["x"])));</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictInlineScript ||
		entries[0].Loud || entries[0].Hits != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	want := "sharedworker:blob,worker:blob,worker:data"
	if strings.Join(entries[0].Shapes, ",") != want {
		t.Fatalf("shapes = %v", entries[0].Shapes)
	}
	if strings.Contains(entries[0].Detail(), "secretcode") {
		t.Fatalf("detail leaks inline code: %s", entries[0].Detail())
	}
}

func TestSameOriginHTTPSQuiet(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			"<script>new Worker(`/workers/w.js`);"+
				`new window.Worker("https://app.example.test/w2.js");</script>`),
	})
	if len(entries) != 1 || entries[0].Verdict != VerdictSameOriginScript ||
		entries[0].Loud || entries[0].Hits != 2 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestVariableAndServiceWorkerIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app",
			`<script>new Worker(scriptUrl);`+
				`navigator.serviceWorker.register("/sw.js");`+
				"new Worker(`https://cdn.other.test/${name}.js`);</script>"),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestAggregationDetailTemplate(t *testing.T) {
	entries := Analyze([]models.Exchange{
		page("https://app.example.test/app", `<script>new Worker("/w.js");</script>`),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/app",
			ResponseBody: `<script>new Worker("/w.js");</script>`},
	})
	if len(entries) != 1 || entries[0].Hits != 2 ||
		len(entries[0].Identities) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, verdict := range []string{
		VerdictHTTPScript, VerdictCrossOriginScript,
		VerdictInlineScript, VerdictSameOriginScript,
	} {
		e := Entry{Template: "/app", Method: "GET", Verdict: verdict,
			Identities: []string{"alice"}, Hits: 1, Statuses: []int{200},
			Shapes: []string{"worker:http"}}
		if d := e.Detail(); !strings.Contains(d, "/app") {
			t.Fatalf("%s detail = %s", verdict, d)
		}
	}
	if got := templateOf("https://app.example.test/users/42/app"); got != "/users/{id}/app" {
		t.Fatalf("templateOf = %q", got)
	}
}
