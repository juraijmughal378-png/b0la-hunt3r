package stateverify

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/replay"
)

// Wave5D (2026-12-22 evening): refusal branches of the
// snapshot gate, markerless-delete gate and delete-lab
// handler/client that the happy-path lab runs never hit.
// Every refusal here must fire before any write traffic.

func TestWave5DWriteClassAndSafeReadBody(t *testing.T) {
	if writeClass("DELETE") != oracle.ClassObjectDelete {
		t.Error("DELETE must class as object_delete")
	}
	if writeClass("POST") != oracle.ClassStateTransition {
		t.Error("POST must class as state_transition")
	}
	for _, m := range []string{"PUT", "PATCH", ""} {
		if writeClass(m) != oracle.ClassObjectWrite {
			t.Errorf("writeClass(%q) must class as object_write", m)
		}
	}
	if !IsSafeReadBody("GET", "") {
		t.Error("empty body must be a safe read")
	}
	if !IsSafeReadBody("POST", `{"query":"{ me { id } }"}`) {
		t.Error("GraphQL query body must be a safe read")
	}
	if IsSafeReadBody("POST", `{"query":"mutation { deleteMe }"}`) {
		t.Error("GraphQL mutation body must not be a safe read")
	}
	if IsSafeReadBody("GET", `{"filter":"x"}`) {
		t.Error("non-QUERY method with a filter body must not be a safe read")
	}
}

func TestWave5DSnapshotReadSafeRefusals(t *testing.T) {
	base := models.Exchange{Method: "GET", URL: "http://127.0.0.1/objects/1"}
	if !snapshotReadSafe(base) {
		t.Fatal("plain GET snapshot must be safe")
	}
	// A recorded-but-absent override header is not a tunnel.
	absent := base
	absent.RequestHeaders = []models.HeaderRecord{{Name: "X-HTTP-Method-Override", Present: false}}
	if !snapshotReadSafe(absent) {
		t.Error("absent override header must not refuse")
	}
	refuse := []struct {
		name string
		ex   models.Exchange
	}{
		{"override header present", models.Exchange{Method: "GET", URL: base.URL,
			RequestHeaders: []models.HeaderRecord{{Name: " x-method-override ", Present: true}}}},
		{"unparseable URL", models.Exchange{Method: "GET", URL: "http://[::1"}},
		{"bad query escape", models.Exchange{Method: "GET", URL: base.URL + "?%zz=1"}},
		{"duplicate query carrier", models.Exchange{Method: "GET",
			URL: base.URL + "?query=%7Bme%7D&query=%7Bme%7D"}},
		{"duplicate operationName", models.Exchange{Method: "GET",
			URL: base.URL + "?query=%7Bme%7D&operationName=A&operationName=B"}},
		{"case-variant query", models.Exchange{Method: "GET", URL: base.URL + "?Query=mutation"}},
		{"array query carrier", models.Exchange{Method: "GET", URL: base.URL + "?query[]=mutation"}},
		{"method tunnel param", models.Exchange{Method: "GET", URL: base.URL + "?_method=DELETE"}},
		{"semicolon tunnel param", models.Exchange{Method: "GET", URL: base.URL + "?a=1;_method=DELETE"}},
		{"persisted query carrier", models.Exchange{Method: "GET", URL: base.URL + "?doc_id=123"}},
		{"extensions carrier", models.Exchange{Method: "GET", URL: base.URL + "?extensions=%7B%7D"}},
		{"body plus URL query", models.Exchange{Method: "POST", URL: base.URL + "?query=%7Bme%7D",
			RequestBody: `{"query":"{ me }"}`}},
		{"mutation in URL query", models.Exchange{Method: "GET",
			URL: base.URL + "?query=mutation%20%7B%20deleteMe%20%7D"}},
		{"operationName alone", models.Exchange{Method: "GET", URL: base.URL + "?operationName=Me"}},
		{"operationName beside body", models.Exchange{Method: "POST",
			URL: base.URL + "?operationName=Me", RequestBody: `{"query":"{ me }"}`}},
		{"mutation body", models.Exchange{Method: "POST", URL: base.URL,
			RequestBody: `{"query":"mutation { deleteMe }"}`}},
	}
	for _, tc := range refuse {
		if snapshotReadSafe(tc.ex) {
			t.Errorf("%s: snapshotReadSafe = true, want refusal", tc.name)
		}
	}
	// A single GraphQL query riding the URL is a safe read.
	// Named operation matching operationName (an anonymous
	// shorthand beside operationName is refused upstream).
	safe := models.Exchange{Method: "GET", URL: base.URL + "?query=query%20Me%20%7B%20me%20%7D&operationName=Me"}
	if !snapshotReadSafe(safe) {
		t.Error("URL GraphQL query snapshot must be safe")
	}
}

func TestWave5DDeleteLabHandlerEdges(t *testing.T) {
	lab, err := NewDeleteLab(DeleteLabDefended)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(lab.Handler())
	defer srv.Close()
	do := func(method, path, user, body string) int {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if user != "" {
			req.Header.Set("Authorization", "Bearer "+user)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	cases := []struct {
		name, method, path, user, body string
		want                           int
	}{
		{"unknown path", "GET", "/nope", DeleteLabOwnerLabel, "", 404},
		{"empty object id", "GET", "/objects/", DeleteLabOwnerLabel, "", 404},
		{"nested object id", "GET", "/objects/a/b", DeleteLabOwnerLabel, "", 404},
		{"wrong method on object", "PUT", "/objects/obj-1", DeleteLabOwnerLabel, "", 405},
		{"plant unauthenticated", "POST", "/objects", "", `{"body":"x"}`, 401},
		{"plant bad json", "POST", "/objects", DeleteLabOwnerLabel, `{nope`, 400},
		{"plant ok", "POST", "/objects", DeleteLabOwnerLabel, `{"body":"x"}`, 201},
	}
	for _, tc := range cases {
		if got := do(tc.method, tc.path, tc.user, tc.body); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
	if lab.Remaining() != 1 {
		t.Errorf("remaining = %d, want the one planted object", lab.Remaining())
	}
}

func TestWave5DDeleteLabClientFailures(t *testing.T) {
	// Scripted server: plant answers vary by body marker.
	mux := http.NewServeMux()
	mux.HandleFunc("/objects", func(w http.ResponseWriter, r *http.Request) {
		var buf [128]byte
		n, _ := r.Body.Read(buf[:])
		switch {
		case strings.Contains(string(buf[:n]), "status500"):
			w.WriteHeader(500)
		case strings.Contains(string(buf[:n]), "noid"):
			w.WriteHeader(201)
			fmt.Fprint(w, `{}`)
		default:
			w.WriteHeader(201)
			fmt.Fprint(w, `{"id":"obj-9"}`)
		}
	})
	mux.HandleFunc("/objects/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/objects/")
		switch {
		case id == "gone":
			w.WriteHeader(404)
		case id == "stuck" && r.Method == http.MethodDelete:
			w.WriteHeader(500)
		case id == "stuck":
			fmt.Fprint(w, `{"id":"stuck"}`)
		case id == "immortal":
			// Delete claims success, object still reads back.
			fmt.Fprint(w, `{"id":"immortal"}`)
		default:
			w.WriteHeader(404)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := deleteLabClient{base: srv.URL, client: srv.Client()}
	ctx := context.Background()

	if id, err := c.plant(ctx, DeleteLabOwnerLabel, "fine"); err != nil || id != "obj-9" {
		t.Errorf("plant ok = %q, %v", id, err)
	}
	if _, err := c.plant(ctx, DeleteLabOwnerLabel, "status500"); err == nil {
		t.Error("plant 500 must error")
	}
	if _, err := c.plant(ctx, DeleteLabOwnerLabel, "noid"); err == nil {
		t.Error("plant without id must error")
	}
	if ok, detail := c.cleanup(ctx, "gone"); !ok || !strings.Contains(detail, "already gone") {
		t.Errorf("cleanup gone = %v, %q", ok, detail)
	}
	if ok, detail := c.cleanup(ctx, "stuck"); ok || !strings.Contains(detail, "CLEANUP FAILED") {
		t.Errorf("cleanup stuck = %v, %q", ok, detail)
	}
	if ok, detail := c.cleanup(ctx, "immortal"); ok || !strings.Contains(detail, "want 404") {
		t.Errorf("cleanup immortal = %v, %q", ok, detail)
	}
	// Transport failure: closed server.
	dead := httptest.NewServer(mux)
	deadURL := dead.URL
	dead.Close()
	dc := deleteLabClient{base: deadURL, client: &http.Client{Transport: &http.Transport{Proxy: nil}}}
	if _, err := dc.plant(ctx, DeleteLabOwnerLabel, "x"); err == nil {
		t.Error("plant against dead server must error")
	}
	if ok, _ := dc.cleanup(ctx, "obj-1"); ok {
		t.Error("cleanup against dead server must fail")
	}
}

func TestWave5DMarkerlessRefusalsBeforeTraffic(t *testing.T) {
	alice := models.Identity{Label: "alice", AuthHeaders: map[string]string{"Authorization": "lab-alice"}}
	bob := models.Identity{Label: "bob", AuthHeaders: map[string]string{"Authorization": "lab-bob"}}
	engine := replay.NewEngine(replay.Options{AllowStateChanging: true, MinInterval: -1})
	readOnly := replay.NewEngine(replay.Options{MinInterval: -1})
	srv := basketServer(false)
	defer srv.Close()
	base := MarkerlessInput{
		Engine: engine, Owner: alice, As: bob,
		Read:         models.Exchange{Method: "GET", URL: srv.URL + "/api/Baskets/14"},
		WriteURL:     srv.URL + "/api/BasketItems/12",
		ObjectToken:  `"BasketItem":{"id":12,"BasketId":14`,
		ControlToken: `"BasketItem":{"id":99,"BasketId":14`,
	}
	cases := []struct {
		name   string
		mutate func(*MarkerlessInput)
	}{
		{"nil engine", func(in *MarkerlessInput) { in.Engine = nil }},
		{"read-only engine", func(in *MarkerlessInput) { in.Engine = readOnly }},
		{"same label", func(in *MarkerlessInput) { in.As.Label = "ALICE" }},
		{"empty label", func(in *MarkerlessInput) { in.As.Label = "" }},
		{"padded label", func(in *MarkerlessInput) { in.As.Label = " bob" }},
		{"control char label", func(in *MarkerlessInput) { in.As.Label = "bo\x01b" }},
		{"delete read method", func(in *MarkerlessInput) { in.Read.Method = "DELETE" }},
		{"mutation read body", func(in *MarkerlessInput) {
			in.Read.Method = "POST"
			in.Read.RequestBody = `{"query":"mutation { deleteMe }"}`
		}},
		{"recorded auth header", func(in *MarkerlessInput) {
			in.Read.RequestHeaders = []models.HeaderRecord{{Name: "Authorization", Present: true}}
		}},
		{"write URL query carrier", func(in *MarkerlessInput) { in.WriteURL += "?id=99" }},
		{"write URL fragment", func(in *MarkerlessInput) { in.WriteURL += "#99" }},
		{"token without id", func(in *MarkerlessInput) { in.ObjectToken = `"BasketItem":{}` }},
	}
	for _, tc := range cases {
		in := base
		tc.mutate(&in)
		if _, err := RunMarkerlessDelete(context.Background(), in); err == nil {
			t.Errorf("%s: must refuse before traffic", tc.name)
		}
	}
	// writeURLBindsToken: full segment only, never substring.
	if !writeURLBindsToken("http://127.0.0.1/items/12", `"id":12`) {
		t.Error("segment id must bind")
	}
	if writeURLBindsToken("http://127.0.0.1/items/123", `"id":12`) {
		t.Error("substring id must not bind")
	}
	if writeURLBindsToken("http://127.0.0.1/items/12", `no id here`) {
		t.Error("token without id must not bind")
	}
	if !writeURLBindsToken("http://127.0.0.1/items/abc-1", `"id":"abc-1"`) {
		t.Error("quoted string id must bind")
	}
}
