package protopollution

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func ex(identity, method, url string, status int, body string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   body,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestNestedProtoKeyServedValueFree(t *testing.T) {
	const secret = "polluted-value-12345"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/users/42/settings", 200,
			`{"profile":{"display_name":"a","__proto__":{"is_admin":"`+secret+`"}}}`),
	}))
	if e.Verdict != VerdictProtoKeyServed || e.Key != KeyProto {
		t.Fatalf("entry = %+v", e)
	}
	if e.Method != "POST" || e.Endpoint != "https://api.example.test/users/{id}/settings" || e.Hits != 1 {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200}) {
		t.Fatalf("entry = %+v", e)
	}
	if detail := e.Detail(); strings.Contains(detail, secret) ||
		!strings.Contains(detail, "__proto__") {
		t.Fatalf("detail = %s", detail)
	}
}

func TestNestedConstructorPrototypeObject(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "PUT", "https://api.example.test/config", 204,
			`{"theme":{"constructor":{"prototype":{"polluted":true}}}}`),
	}))
	// The pair only: the inner "prototype" must not also
	// count as the bare key.
	if e.Key != KeyConstructorPrototype || e.Verdict != VerdictProtoKeyServed {
		t.Fatalf("entry = %+v", e)
	}
}

func TestJSONKeyPathSpellings(t *testing.T) {
	for _, tc := range []struct {
		body string
		key  string
	}{
		{`{"__proto__":{"x":1}}`, KeyProto},
		{`{"a.__proto__.x":1}`, KeyProto},
		{`{"a[__proto__][x]":1}`, KeyProto},
		{`{"a[\"__proto__\"]":1}`, KeyProto},
		{`{"constructor.prototype.x":1}`, KeyConstructorPrototype},
		{`{"a[constructor][prototype][x]":1}`, KeyConstructorPrototype},
		{`{"a.constructor":{"prototype.x":1}}`, KeyConstructorPrototype},
		{`{"a":{"prototype":{"x":1}}}`, KeyPrototype},
		{`{"a.prototype.x":1}`, KeyPrototype},
		{`[{"items":[{"__proto__":{"x":1}}]}]`, KeyProto},
		// Unicode-escaped key decodes to __proto__.
		{`{"\u005f\u005fproto\u005f\u005f":{"x":1}}`, KeyProto},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/x", 200, tc.body),
		}))
		if e.Key != tc.key {
			t.Fatalf("body %s key = %s, want %s", tc.body, e.Key, tc.key)
		}
	}
}

func TestQueryFormBodyRefused(t *testing.T) {
	const secret = "form-secret-67890"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/profile", 400,
			"user[name]=a&user[__proto__][is_admin]="+secret),
	}))
	if e.Key != KeyProto || e.Verdict != VerdictProtoKeyRefused {
		t.Fatalf("entry = %+v", e)
	}
	if detail := e.Detail(); strings.Contains(detail, secret) {
		t.Fatalf("detail leaks form value: %s", detail)
	}
}

func TestQueryFormSpellings(t *testing.T) {
	for _, tc := range []struct {
		body string
		key  string
	}{
		{"__proto__[x]=1", KeyProto},
		{"a.__proto__.x=1", KeyProto},
		{"constructor.prototype.x=1", KeyConstructorPrototype},
		{"a[constructor][prototype][x]=1", KeyConstructorPrototype},
		{"a[prototype][x]=1", KeyPrototype},
		// Percent-encoded and double-encoded names.
		{"%5f%5fproto%5f%5f%5bx%5d=1", KeyProto},
		{"%255f%255fproto%255f%255f=1", KeyProto},
		// Percent-encoded JSON body with no field name.
		{"%7B%22__proto__%22%3A%7B%22x%22%3A1%7D%7D", KeyProto},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/x", 200, tc.body),
		}))
		if e.Key != tc.key {
			t.Fatalf("body %s key = %s, want %s", tc.body, e.Key, tc.key)
		}
	}
}

func TestURLQueryKeyInventoriedEndpointStripped(t *testing.T) {
	const secret = "query-secret-abc"
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET",
			"https://api.example.test/search?filter[__proto__][x]="+secret, 200, ""),
	}))
	if e.Key != KeyProto || e.Verdict != VerdictProtoKeyServed {
		t.Fatalf("entry = %+v", e)
	}
	if strings.Contains(e.Endpoint, secret) || strings.Contains(e.Endpoint, "__proto__") {
		t.Fatalf("endpoint leaks query: %s", e.Endpoint)
	}
	if detail := e.Detail(); strings.Contains(detail, secret) {
		t.Fatalf("detail leaks query value: %s", detail)
	}
}

func TestBenignPrototypeWordInValueIgnored(t *testing.T) {
	entries := Analyze([]models.Exchange{
		// The words as JSON values, at any depth.
		ex("alice", "POST", "https://api.example.test/notes", 200,
			`{"note":"the prototype pattern","nested":{"label":"__proto__"},`+
				`"path":"constructor.prototype","constructor":"prototype"}`),
		// The words as form and query values.
		ex("alice", "POST", "https://api.example.test/notes?label=__proto__", 200,
			"note=prototype&label=constructor.prototype"),
		// A lone constructor key with no prototype under it,
		// and case variants JavaScript would not pollute via.
		ex("alice", "POST", "https://api.example.test/notes", 200,
			`{"constructor":{"name":"x"},"__Proto__":{"x":1},"Prototype":{"x":1}}`),
	})
	if len(entries) != 0 {
		t.Fatalf("benign values inventoried: %+v", entries)
	}
}

func TestGroupingIdentitiesStatusesAndKeys(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("bob", "post", "https://api.example.test/users/7/settings", 403,
			`{"__proto__":{"x":1},"__proto__.y":2}`),
		ex("alice", "POST", "https://API.example.test/users/9/settings/", 201,
			`{"a":{"__proto__":{"x":1}}}`),
		// Same endpoint, different key: its own entry.
		ex("alice", "POST", "https://api.example.test/users/9/settings", 400,
			`{"constructor":{"prototype":{"x":1}}}`),
		// Same endpoint and key, different method: its own entry.
		ex("alice", "PATCH", "https://api.example.test/users/9/settings", 400,
			`{"__proto__":{"x":1}}`),
	})
	if len(entries) != 3 {
		t.Fatalf("want 3 entries, got %+v", entries)
	}
	// Loudest first: the served POST __proto__ group, its
	// two hits folded across numeric IDs and host casing.
	served := entries[0]
	if served.Verdict != VerdictProtoKeyServed || served.Key != KeyProto ||
		served.Method != "POST" || served.Hits != 2 {
		t.Fatalf("served entry = %+v", served)
	}
	if !reflect.DeepEqual(served.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(served.Statuses, []int{201, 403}) {
		t.Fatalf("served entry = %+v", served)
	}
	for _, e := range entries[1:] {
		if e.Verdict != VerdictProtoKeyRefused || e.Hits != 1 {
			t.Fatalf("entry = %+v", e)
		}
	}
}

func TestRefusedOnlyWhenEveryStatus4xx(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 400, `{"__proto__":{}}`),
		ex("alice", "POST", "https://api.example.test/x", 403, `{"__proto__":{}}`),
	}))
	if e.Verdict != VerdictProtoKeyRefused || e.Hits != 2 {
		t.Fatalf("entry = %+v", e)
	}
}

func TestInconclusiveShapes(t *testing.T) {
	for _, statuses := range [][]int{{500}, {302}, {0}, {400, 500}, {403, 302}} {
		exchanges := make([]models.Exchange, 0, len(statuses))
		for _, status := range statuses {
			exchanges = append(exchanges,
				ex("alice", "POST", "https://api.example.test/x", status,
					`{"__proto__":{}}`))
		}
		e := only(t, Analyze(exchanges))
		if e.Verdict != VerdictProtoKeyInconclusive {
			t.Fatalf("statuses %v verdict = %s", statuses, e.Verdict)
		}
	}
}

func TestServedOutranksRefusalInGroup(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/x", 400, `{"__proto__":{}}`),
		ex("alice", "POST", "https://api.example.test/x", 200, `{"__proto__":{}}`),
	}))
	if e.Verdict != VerdictProtoKeyServed {
		t.Fatalf("entry = %+v", e)
	}
}

func TestEmptyAndBenignTraffic(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("nil exchanges: %+v", entries)
	}
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "https://api.example.test/x", 200, ""),
		ex("alice", "POST", "https://api.example.test/x", 200,
			`{"name":"a","settings":{"theme":"dark"}}`),
		ex("alice", "POST", "https://api.example.test/x", 200, "name=a&theme=dark"),
		// Malformed JSON is not guessed at.
		ex("alice", "POST", "https://api.example.test/x", 200, `{"__proto__":`),
	})
	if len(entries) != 0 {
		t.Fatalf("benign traffic inventoried: %+v", entries)
	}
}

func TestResponseBodyIgnored(t *testing.T) {
	exchange := ex("alice", "GET", "https://api.example.test/x", 200, "")
	exchange.ResponseBody = `{"__proto__":{"x":1}}`
	if entries := Analyze([]models.Exchange{exchange}); len(entries) != 0 {
		t.Fatalf("response body inventoried: %+v", entries)
	}
}

func TestSortingLoudestFirst(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "POST", "https://api.example.test/refused", 400, `{"__proto__":{}}`),
		ex("alice", "POST", "https://api.example.test/inconclusive", 500, `{"__proto__":{}}`),
		ex("alice", "POST", "https://api.example.test/served", 200, `{"__proto__":{}}`),
	})
	want := []string{VerdictProtoKeyServed, VerdictProtoKeyInconclusive, VerdictProtoKeyRefused}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict {
			t.Fatalf("entries[%d] verdict = %s, want %s", i, entries[i].Verdict, verdict)
		}
	}
}

func TestDetailNamesKeyForEveryVerdict(t *testing.T) {
	for _, tc := range []struct {
		status  int
		verdict string
	}{
		{200, VerdictProtoKeyServed},
		{400, VerdictProtoKeyRefused},
		{500, VerdictProtoKeyInconclusive},
	} {
		e := only(t, Analyze([]models.Exchange{
			ex("alice", "POST", "https://api.example.test/x", tc.status,
				`{"constructor":{"prototype":{"x":"hidden-value"}}}`),
		}))
		if e.Verdict != tc.verdict {
			t.Fatalf("status %d verdict = %s", tc.status, e.Verdict)
		}
		detail := e.Detail()
		if !strings.Contains(detail, "constructor.prototype") ||
			strings.Contains(detail, "hidden-value") {
			t.Fatalf("detail = %s", detail)
		}
	}
}
