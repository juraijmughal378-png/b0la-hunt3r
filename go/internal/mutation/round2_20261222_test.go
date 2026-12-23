package mutation

import (
	"reflect"
	"strings"
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

func jsonExchange(method, body string) models.Exchange {
	return models.Exchange{
		Method:      method,
		URL:         "https://lab.test/api/orders/42",
		RequestBody: body,
		RequestHeaders: []models.HeaderRecord{
			{Name: "Content-Type", Value: "application/json; charset=utf-8", Present: true},
		},
	}
}

func TestVerbSwapPlanFromGET(t *testing.T) {
	plan := VerbSwapPlan(models.Exchange{Method: "GET", URL: "https://lab.test/api/users/42"})
	want := []struct {
		verb, class, judge string
		requires           bool
	}{
		{"HEAD", SafetySafe, JudgeRead, false},
		{"OPTIONS", SafetySafe, JudgeRead, false},
		{"QUERY", SafetySafe, JudgeRead, false},
		{"POST", SafetyDestructive, JudgeWrite, true},
		{"PUT", SafetyDestructive, JudgeWrite, true},
		{"PATCH", SafetyDestructive, JudgeWrite, true},
		{"DELETE", SafetyDestructive, JudgeWrite, true},
	}
	if len(plan) != len(want) {
		t.Fatalf("got %d entries, want %d: %+v", len(plan), len(want), plan)
	}
	for i, w := range want {
		e := plan[i]
		if e.Kind != KindVerbSwap || e.OriginalMethod != "GET" || e.Method != w.verb ||
			e.URL != "https://lab.test/api/users/42" ||
			e.SafetyClass != w.class || e.OracleJudge != w.judge ||
			e.RequiresAllowWrites != w.requires {
			t.Errorf("entry %d = %+v, want verb %s class %s judge %s requires %t",
				i, e, w.verb, w.class, w.judge, w.requires)
		}
	}
}

func TestVerbSwapPlanBodyHandling(t *testing.T) {
	// Write original: safe swaps drop the body, write swaps
	// carry it (and its content type) unchanged.
	plan := VerbSwapPlan(jsonExchange("PUT", `{"owner_id":42}`))
	byVerb := map[string]PlanEntry{}
	for _, e := range plan {
		byVerb[e.Method] = e
	}
	if _, ok := byVerb["PUT"]; ok {
		t.Errorf("original verb must not be proposed: %+v", plan)
	}
	for _, verb := range []string{"GET", "HEAD", "OPTIONS"} {
		e := byVerb[verb]
		if e.Body != "" || e.ContentType != "" || e.Headers != nil ||
			e.SafetyClass != SafetySafe || e.RequiresAllowWrites {
			t.Errorf("safe swap %s must carry no body and need no allow-writes: %+v", verb, e)
		}
	}
	for _, verb := range []string{"POST", "PATCH", "DELETE"} {
		e := byVerb[verb]
		if e.Body != `{"owner_id":42}` ||
			e.ContentType != "application/json; charset=utf-8" ||
			e.Headers["Content-Type"] != e.ContentType ||
			e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites ||
			e.OracleJudge != JudgeWrite {
			t.Errorf("write swap %s must carry body, be destructive and gated: %+v", verb, e)
		}
	}
}

func TestVerbSwapPlanNeverProposesTraceConnect(t *testing.T) {
	for _, method := range []string{"GET", "POST", "DELETE", "TRACE", "custom-verb"} {
		for _, e := range VerbSwapPlan(models.Exchange{Method: method, URL: "https://lab.test/x"}) {
			if e.Method == "TRACE" || e.Method == "CONNECT" || e.Method == strings.ToUpper(method) {
				t.Errorf("from %s: forbidden/self swap proposed: %+v", method, e)
			}
		}
	}
	if got := VerbSwapPlan(models.Exchange{Method: "  ", URL: "https://lab.test/x"}); got != nil {
		t.Errorf("empty method: got %+v, want nil", got)
	}
	if got := VerbSwapPlan(models.Exchange{Method: "GE T", URL: "https://lab.test/x"}); got != nil {
		t.Errorf("invalid method token: got %+v, want nil", got)
	}
	if got := VerbSwapPlan(models.Exchange{Method: "GET"}); got != nil {
		t.Errorf("empty URL: got %+v, want nil", got)
	}
	// Lower-case recorded method normalises.
	plan := VerbSwapPlan(models.Exchange{Method: "get", URL: "https://lab.test/x"})
	if len(plan) == 0 || plan[0].OriginalMethod != "GET" || plan[0].Method != "HEAD" {
		t.Errorf("lower-case get: %+v", plan)
	}
}

func TestContentTypeSwapPlanEncodings(t *testing.T) {
	body := `{"owner_id":42,"userId":"a b&c","note":"keep-out","valid":true,"nested":{"id":7},"tags_id":[1]}`
	plan := ContentTypeSwapPlan(jsonExchange("POST", body))
	if len(plan) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(plan), plan)
	}
	// Only scalar ID fields, sorted; note/valid/nested/tags_id excluded.
	wantFields := []string{"owner_id", "userId"}
	wantBodies := []string{
		"owner_id=42&userId=a+b%26c",
		`<?xml version="1.0" encoding="UTF-8"?><request><owner_id>42</owner_id><userId>a b&amp;c</userId></request>`,
		"--" + multipartBoundary + "\r\n" +
			"Content-Disposition: form-data; name=\"owner_id\"\r\n\r\n42\r\n" +
			"--" + multipartBoundary + "\r\n" +
			"Content-Disposition: form-data; name=\"userId\"\r\n\r\na b&c\r\n" +
			"--" + multipartBoundary + "--\r\n",
	}
	wantTypes := []string{
		"application/x-www-form-urlencoded",
		"application/xml",
		"multipart/form-data; boundary=" + multipartBoundary,
	}
	for i, e := range plan {
		if e.Kind != KindContentTypeSwap || e.Method != "POST" || e.OriginalMethod != "POST" ||
			e.ContentType != wantTypes[i] || e.Body != wantBodies[i] ||
			!reflect.DeepEqual(e.Fields, wantFields) ||
			e.Headers["Content-Type"] != wantTypes[i] {
			t.Errorf("entry %d = %+v\nwant type %q body %q fields %v",
				i, e, wantTypes[i], wantBodies[i], wantFields)
		}
		// POST original: every re-encoding is a write.
		if e.SafetyClass != SafetyDestructive || !e.RequiresAllowWrites || e.OracleJudge != JudgeWrite {
			t.Errorf("entry %d safety = %s/%t/%s, want destructive/true/write",
				i, e.SafetyClass, e.RequiresAllowWrites, e.OracleJudge)
		}
		if strings.Contains(e.Description, "a b&c") || strings.Contains(e.Description, "42") {
			t.Errorf("description embeds an ID value: %q", e.Description)
		}
	}
}

func TestContentTypeSwapPlanSafetyByMethod(t *testing.T) {
	body := `{"id":"obj-9"}`
	for _, tc := range []struct {
		method, class, judge string
		requires             bool
	}{
		{"GET", SafetySafe, JudgeRead, false},
		{"HEAD", SafetySafe, JudgeRead, false},
		{"OPTIONS", SafetySafe, JudgeRead, false},
		{"QUERY", SafetySafe, JudgeRead, false},
		{"POST", SafetyDestructive, JudgeWrite, true},
		{"DELETE", SafetyDestructive, JudgeWrite, true},
		{"PURGE", SafetyDestructive, JudgeWrite, true}, // unknown fails closed
	} {
		plan := ContentTypeSwapPlan(jsonExchange(tc.method, body))
		if len(plan) != 3 {
			t.Fatalf("%s: got %d entries, want 3", tc.method, len(plan))
		}
		for _, e := range plan {
			if e.SafetyClass != tc.class || e.OracleJudge != tc.judge ||
				e.RequiresAllowWrites != tc.requires {
				t.Errorf("%s entry safety = %s/%s/%t, want %s/%s/%t",
					tc.method, e.SafetyClass, e.OracleJudge, e.RequiresAllowWrites,
					tc.class, tc.judge, tc.requires)
			}
		}
	}
}

func TestContentTypeSwapPlanRefusals(t *testing.T) {
	cases := map[string]models.Exchange{
		"no ID fields":   jsonExchange("POST", `{"note":"x","valid":1}`),
		"array body":     jsonExchange("POST", `[{"id":1}]`),
		"invalid JSON":   jsonExchange("POST", `{"id":`),
		"empty body":     jsonExchange("POST", ``),
		"bool/null ID":   jsonExchange("POST", `{"id":true,"owner_id":null}`),
		"empty URL":      {Method: "POST", RequestBody: `{"id":1}`},
		"invalid method": jsonExchange("PO ST", `{"id":1}`),
		"non-JSON recorded CT": {
			Method: "POST", URL: "https://lab.test/x", RequestBody: `{"id":1}`,
			RequestHeaders: []models.HeaderRecord{
				{Name: "Content-Type", Value: "text/plain", Present: true},
			},
		},
	}
	for name, ex := range cases {
		if got := ContentTypeSwapPlan(ex); got != nil {
			t.Errorf("%s: got %+v, want nil", name, got)
		}
	}
	// +json suffix and missing CT with JSON body are accepted.
	ex := jsonExchange("POST", `{"id":1}`)
	ex.RequestHeaders[0].Value = "application/vnd.api+json"
	if got := ContentTypeSwapPlan(ex); len(got) != 3 {
		t.Errorf("+json CT: got %d entries, want 3", len(got))
	}
	ex.RequestHeaders = nil
	if got := ContentTypeSwapPlan(ex); len(got) != 3 {
		t.Errorf("missing CT, JSON body: got %d entries, want 3", len(got))
	}
}

func TestContentTypeSwapEscapingAndBoundaryCollision(t *testing.T) {
	// XML-hostile value and a value containing the fixed
	// multipart boundary: XML must escape, boundary must
	// extend deterministically, form must percent-encode.
	body := `{"id":"<x>&\"'` + multipartBoundary + `"}`
	plan := ContentTypeSwapPlan(jsonExchange("POST", body))
	if len(plan) != 3 {
		t.Fatalf("got %d entries, want 3", len(plan))
	}
	if !strings.Contains(plan[1].Body, "&lt;x&gt;&amp;&quot;&apos;") ||
		strings.Contains(plan[1].Body, "<x>") {
		t.Errorf("XML body not escaped: %q", plan[1].Body)
	}
	wantBoundary := multipartBoundary + "-x"
	if plan[2].ContentType != "multipart/form-data; boundary="+wantBoundary ||
		!strings.HasPrefix(plan[2].Body, "--"+wantBoundary+"\r\n") ||
		!strings.HasSuffix(plan[2].Body, "--"+wantBoundary+"--\r\n") {
		t.Errorf("multipart boundary collision not extended: %q / %q",
			plan[2].ContentType, plan[2].Body)
	}
	if strings.Contains(plan[0].Body, "<") || strings.Contains(plan[0].Body, "&\"") {
		t.Errorf("form body not encoded: %q", plan[0].Body)
	}
}

func TestRound2PlanDeterministicAndOrdered(t *testing.T) {
	ex := jsonExchange("POST", `{"z_id":3,"a_id":"one","mId":2}`)
	first := Round2Plan(ex)
	// 7 verb swaps (POST excluded, QUERY included) + 3
	// content-type swaps.
	if len(first) != 10 {
		t.Fatalf("got %d entries, want 10: %+v", len(first), first)
	}
	for i := 0; i < 20; i++ {
		again := Round2Plan(ex)
		if len(again) != len(first) {
			t.Fatalf("run %d: %d entries, want %d", i, len(again), len(first))
		}
		for j := range first {
			if planKey(again[j]) != planKey(first[j]) ||
				!reflect.DeepEqual(again[j].Fields, first[j].Fields) ||
				again[j].Description != first[j].Description {
				t.Fatalf("run %d entry %d differs:\n%+v\n%+v", i, j, again[j], first[j])
			}
		}
	}
	// Verb entries first, safe before destructive; then CT.
	if first[0].Method != "GET" || first[0].SafetyClass != SafetySafe ||
		first[3].Method != "QUERY" || first[3].SafetyClass != SafetySafe ||
		first[4].Method != "PUT" || first[4].SafetyClass != SafetyDestructive ||
		first[7].Kind != KindContentTypeSwap {
		t.Errorf("unexpected plan order: %+v", first)
	}
	if !reflect.DeepEqual(first[7].Fields, []string{"a_id", "mId", "z_id"}) {
		t.Errorf("fields not sorted: %v", first[7].Fields)
	}
	// Every entry carries a safety class and a judge, and
	// destructive always implies allow-writes + write judge.
	for _, e := range first {
		if e.SafetyClass == SafetyDestructive &&
			(!e.RequiresAllowWrites || e.OracleJudge != JudgeWrite) {
			t.Errorf("destructive entry not gated/write-judged: %+v", e)
		}
		if e.SafetyClass == SafetySafe &&
			(e.RequiresAllowWrites || e.OracleJudge != JudgeRead) {
			t.Errorf("safe entry gated or write-judged: %+v", e)
		}
		if e.SafetyClass != SafetySafe && e.SafetyClass != SafetyDestructive {
			t.Errorf("entry without safety class: %+v", e)
		}
	}
}

func TestIsIDFieldName(t *testing.T) {
	for _, name := range []string{"id", "ID", "uuid", "owner_id", "account-id",
		"userId", "userID", "owner_uuid", "tenantUuid"} {
		if !isIDFieldName(name) {
			t.Errorf("isIDFieldName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"valid", "grid", "video", "identity", "name", "_id", "id_value"} {
		if isIDFieldName(name) {
			t.Errorf("isIDFieldName(%q) = true, want false", name)
		}
	}
}
