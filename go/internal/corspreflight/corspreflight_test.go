package corspreflight

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

const testOrigin = "https://evil.example"

func ex(identity, method, url string, status int, requestBody, responseBody string) models.Exchange {
	return models.Exchange{
		IdentityLabel: identity,
		Method:        method,
		URL:           url,
		Status:        status,
		RequestBody:   requestBody,
		ResponseBody:  responseBody,
	}
}

func only(t *testing.T, entries []Entry) Entry {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("want 1 entry, got %d: %+v", len(entries), entries)
	}
	return entries[0]
}

func TestPreflightServedMultiIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/api/items", 204, "", ""),
		ex("bob", "OPTIONS", "http://lab/api/items", 200, "", "{}"),
	}))
	if e.Verdict != VerdictPreflightServedMultiIdentity {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Method != "OPTIONS" || e.Endpoint != "http://lab/api/items" {
		t.Fatalf("entry = %+v", e)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) {
		t.Fatalf("identities = %v", e.Identities)
	}
	if e.Hits != 2 || !reflect.DeepEqual(e.Statuses, []int{200, 204}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestPreflightServedSingleIdentity(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "options", "http://lab/api/items", 204, "", ""),
		ex("alice", "OPTIONS", "http://lab/api/items", 204, "", ""),
	}))
	if e.Verdict != VerdictPreflightServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Hits != 2 || !reflect.DeepEqual(e.Identities, []string{"alice"}) {
		t.Fatalf("entry = %+v", e)
	}
}

// Multi-identity needs 2xx to both: one served and one
// refused identity is preflight_served, not multi.
func TestPreflightServedNotMultiWhenSecondRefused(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/api/items", 204, "", ""),
		ex("bob", "OPTIONS", "http://lab/api/items", 403, "", ""),
	}))
	if e.Verdict != VerdictPreflightServed {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{204, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

func TestPreflightRefused4xxOnly(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/api/items", 403, "", ""),
		ex("bob", "OPTIONS", "http://lab/api/items", 405, "", ""),
	}))
	if e.Verdict != VerdictPreflightRefused {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Hits != 2 || !reflect.DeepEqual(e.Statuses, []int{403, 405}) {
		t.Fatalf("entry = %+v", e)
	}
}

// No 2xx and not 4xx-only matches no verdict: no entry.
func TestPreflightNon4xxFailureOmitted(t *testing.T) {
	for _, statuses := range [][]int{{500}, {403, 500}, {302}} {
		exchanges := []models.Exchange{}
		for _, status := range statuses {
			exchanges = append(exchanges,
				ex("alice", "OPTIONS", "http://lab/api/items", status, "", ""))
		}
		if entries := Analyze(exchanges); len(entries) != 0 {
			t.Fatalf("statuses %v: entries = %+v", statuses, entries)
		}
	}
}

func TestOriginParamReflectedFromQuery(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/echo?origin="+testOrigin, 200, "",
			`{"allowed":"`+testOrigin+`"}`),
	}))
	if e.Verdict != VerdictOriginParamReflected {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Method != "GET" || e.Endpoint != "http://lab/api/echo" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestOriginParamReflectedFromJSONBody(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/echo", 200,
			`{"meta":{"Origin":"`+testOrigin+`"}}`,
			"origin seen: "+testOrigin),
	}))
	if e.Verdict != VerdictOriginParamReflected {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestOriginParamReflectedFromFormBody(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "POST", "http://lab/api/echo", 200,
			"Origin=https%3A%2F%2Fevil.example&x=1",
			"origin seen: "+testOrigin),
	}))
	if e.Verdict != VerdictOriginParamReflected {
		t.Fatalf("verdict = %s", e.Verdict)
	}
}

func TestOriginParamNotReflectedOmitted(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/echo?origin="+testOrigin, 200, "", `{"ok":true}`),
		ex("alice", "POST", "http://lab/api/echo", 200,
			`{"origin":"`+testOrigin+`"}`, `{"ok":true}`),
		// Empty origin value never counts as reflected.
		ex("alice", "GET", "http://lab/api/echo?origin=", 200, "", "anything"),
		// Ordinary traffic with no OPTIONS and no origin param.
		ex("alice", "GET", "http://lab/api/items", 200, "", "{}"),
	})
	if len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}

// The origin value must never appear in Detail — or
// anywhere else on the entry.
func TestOriginValueNeverInDetailOrEntry(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "GET", "http://lab/api/echo?origin="+testOrigin, 200, "",
			`{"allowed":"`+testOrigin+`"}`),
		ex("alice", "OPTIONS", "http://lab/api/echo?origin="+testOrigin, 204, "",
			"origin seen: "+testOrigin),
	})
	// GET reflected + OPTIONS preflight + OPTIONS reflected.
	if len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if strings.Contains(e.Detail(), testOrigin) {
			t.Fatalf("origin value leaked into Detail: %q", e.Detail())
		}
		if strings.Contains(fmt.Sprintf("%+v", e), testOrigin) {
			t.Fatalf("origin value leaked into entry: %+v", e)
		}
	}
}

// Grouping: ID-shaped path segments fold to {id}, the
// query string is stripped, and hits/identities/statuses
// aggregate across the group.
func TestGroupingByEndpointTemplate(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/api/items/1?x=1", 204, "", ""),
		ex("bob", "OPTIONS", "http://lab/api/items/2", 200, "", ""),
		ex("alice", "OPTIONS", "http://lab/api/items/3", 403, "", ""),
	}))
	if e.Endpoint != "http://lab/api/items/{id}" {
		t.Fatalf("endpoint = %s", e.Endpoint)
	}
	if e.Verdict != VerdictPreflightServedMultiIdentity {
		t.Fatalf("verdict = %s", e.Verdict)
	}
	if e.Hits != 3 || !reflect.DeepEqual(e.Identities, []string{"alice", "bob"}) ||
		!reflect.DeepEqual(e.Statuses, []int{200, 204, 403}) {
		t.Fatalf("entry = %+v", e)
	}
}

// A reflected origin on an OPTIONS exchange is its own
// entry beside the preflight entry, not merged into it.
func TestReflectedOriginSeparateFromPreflight(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/api/echo?origin="+testOrigin, 204, "",
			"origin seen: "+testOrigin),
	})
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].Verdict != VerdictPreflightServed ||
		entries[1].Verdict != VerdictOriginParamReflected {
		t.Fatalf("entries = %+v", entries)
	}
	for _, e := range entries {
		if e.Hits != 1 || e.Method != "OPTIONS" || e.Endpoint != "http://lab/api/echo" {
			t.Fatalf("entry = %+v", e)
		}
	}
}

func TestVerdictReportingOrder(t *testing.T) {
	entries := Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/refused", 403, "", ""),
		ex("alice", "GET", "http://lab/echo?origin="+testOrigin, 200, "",
			"origin seen: "+testOrigin),
		ex("alice", "OPTIONS", "http://lab/served", 204, "", ""),
		ex("alice", "OPTIONS", "http://lab/multi", 204, "", ""),
		ex("bob", "OPTIONS", "http://lab/multi", 204, "", ""),
	})
	want := []string{
		VerdictPreflightServedMultiIdentity,
		VerdictPreflightServed,
		VerdictOriginParamReflected,
		VerdictPreflightRefused,
	}
	if len(entries) != len(want) {
		t.Fatalf("entries = %+v", entries)
	}
	for i, verdict := range want {
		if entries[i].Verdict != verdict {
			t.Fatalf("entries[%d].Verdict = %s, want %s", i, entries[i].Verdict, verdict)
		}
	}
}

func TestDetailStatesHeaderLimit(t *testing.T) {
	e := only(t, Analyze([]models.Exchange{
		ex("alice", "OPTIONS", "http://lab/api/items", 204, "", ""),
	}))
	if !strings.Contains(e.Detail(), "headers are not judged by this module") {
		t.Fatalf("detail = %q", e.Detail())
	}
}

func TestEmptyInput(t *testing.T) {
	if entries := Analyze(nil); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries := Analyze([]models.Exchange{}); len(entries) != 0 {
		t.Fatalf("entries = %+v", entries)
	}
}
