package differ

import "testing"

// Lane BB (2026-12-30) residuals: ULID/nanoid request IDs,
// elapsedMs-family timings, cache-buster parameters and
// trace/span IDs. Judged by name, never by value shape
// alone: a ULID/nanoid under request/trace/span labels
// rotates, but the same shapes as a bare object id are the
// signal and stay different. Private usage counters
// (request/trace/span counts) are account state, not
// engagement noise, and must stay different.
func TestLaneBBResidualRotationMasks(t *testing.T) {
	ulidA, ulidB := "01ARZ3NDEKTSV4RRFFQ69G5FAV", "01BX5ZZKBKACTAV9WEVGEMMVRZ"
	nanoA, nanoB := "V1StGXR8_Z5jdHi6B-myT", "a1B2c3D4e5F6g7H8i9J0k"
	for _, tc := range []struct {
		name    string
		profile Profile
		a, b    string
	}{
		{"json request ulid", ProfileJSON,
			`{"id":42,"request_id":"` + ulidA + `"}`,
			`{"id":42,"request_id":"` + ulidB + `"}`},
		{"json request nanoid", ProfileJSON,
			`{"id":42,"requestId":"` + nanoA + `"}`,
			`{"id":42,"requestId":"` + nanoB + `"}`},
		{"json trace ulid span nanoid", ProfileJSON,
			`{"id":42,"traceId":"` + ulidA + `","spanId":"` + nanoA + `"}`,
			`{"id":42,"traceId":"` + ulidB + `","spanId":"` + nanoB + `"}`},
		{"json elapsedMillis family", ProfileJSON,
			`{"id":42,"elapsedMillis":12,"durationMilliseconds":13,"tookMillis":14,"latencyMicros":15,"elapsedNanos":16}`,
			`{"id":42,"elapsedMillis":87,"durationMilliseconds":88,"tookMillis":89,"latencyMicros":90,"elapsedNanos":91}`},
		{"json elapsedMs unit string", ProfileJSON,
			`{"id":42,"elapsedMs":"12ms"}`,
			`{"id":42,"elapsedMs":"87ms"}`},
		{"xml elapsedMillis parentSpanId", ProfileXML,
			`<r><id>42</id><elapsedMillis>12</elapsedMillis><parentSpanId>aaa111</parentSpanId></r>`,
			`<r><id>42</id><elapsedMillis>87</elapsedMillis><parentSpanId>bbb222</parentSpanId></r>`},
		{"form elapsedMillis", ProfileForm,
			`id=42&elapsedMillis=12`, `id=42&elapsedMillis=87`},
		{"text elapsedMs assignment", ProfileText,
			`id=42 elapsedMs=12`, `id=42 elapsedMs=87`},
		{"json cacheBust param", ProfileJSON,
			`{"id":42,"url":"/app.js?cacheBust=111"}`,
			`{"id":42,"url":"/app.js?cacheBust=222"}`},
		{"json cache_bust and _cb params", ProfileJSON,
			`{"id":42,"a":"/app.js?cache_bust=111","b":"/app.css?_cb=333"}`,
			`{"id":42,"a":"/app.js?cache_bust=222","b":"/app.css?_cb=444"}`},
		{"html cacheBust param", ProfileHTML,
			`<script src="/app.js?cacheBust=111"></script><p>alice</p>`,
			`<script src="/app.js?cacheBust=222"></script><p>alice</p>`},
		{"json vendor trace ids", ProfileJSON,
			`{"id":42,"x-datadog-parent-id":"111","x-b3-parentspanid":"aaa","ot-tracer-traceid":"bbb","ot-tracer-spanid":"ccc","x-instana-t":"ddd","x-instana-s":"eee","elastic-apm-traceparent":"00-aaa-bbb-01"}`,
			`{"id":42,"x-datadog-parent-id":"222","x-b3-parentspanid":"fff","ot-tracer-traceid":"ggg","ot-tracer-spanid":"hhh","x-instana-t":"iii","x-instana-s":"jjj","elastic-apm-traceparent":"00-ccc-ddd-01"}`},
		{"text vendor trace assignments", ProfileText,
			"x-datadog-parent-id: 111 x-instana-t: aaa alice",
			"x-datadog-parent-id: 222 x-instana-t: bbb alice"},
	} {
		if !DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: different, want equal (rotation only)", tc.name)
		}
	}
}

func TestLaneBBPrivateSignalStaysDifferent(t *testing.T) {
	ulidA, ulidB := "01ARZ3NDEKTSV4RRFFQ69G5FAV", "01BX5ZZKBKACTAV9WEVGEMMVRZ"
	nanoA, nanoB := "V1StGXR8_Z5jdHi6B-myT", "a1B2c3D4e5F6g7H8i9J0k"
	for _, tc := range []struct {
		name    string
		profile Profile
		a, b    string
	}{
		// Bare ULID/nanoid object IDs are signal.
		{"json bare ulid id", ProfileJSON,
			`{"id":"` + ulidA + `"}`, `{"id":"` + ulidB + `"}`},
		{"json bare nanoid id", ProfileJSON,
			`{"id":"` + nanoA + `"}`, `{"id":"` + nanoB + `"}`},
		// Private usage counters stay, in auto and JSON.
		{"request_count", ProfileAuto,
			`{"request_count":1}`, `{"request_count":99}`},
		{"trace_count json", ProfileJSON,
			`{"trace_count":1}`, `{"trace_count":99}`},
		{"spanCount json", ProfileJSON,
			`{"spanCount":1}`, `{"spanCount":99}`},
		{"api_request_count", ProfileAuto,
			`{"api_request_count":1}`, `{"api_request_count":99}`},
		// Digit-free cache-buster value and empty-vs-present
		// are content/state, as with cb=.
		{"cacheBust word value", ProfileJSON,
			`{"id":42,"url":"/app.js?cacheBust=alice"}`,
			`{"id":42,"url":"/app.js?cacheBust=bob"}`},
		{"cacheBust empty vs present", ProfileJSON,
			`{"id":42,"url":"/app.js?cacheBust="}`,
			`{"id":42,"url":"/app.js?cacheBust=111"}`},
		// Document version is a private counter, not a
		// cache-buster (asset-only ?v= rule already guards).
		{"document version param", ProfileJSON,
			`{"url":"/docs/42?version=1"}`, `{"url":"/docs/42?version=99"}`},
		// Notes compounds and prose under timing labels stay.
		{"vendor trace notes", ProfileJSON,
			`{"id":42,"x-instana-t-notes":"alice diary"}`,
			`{"id":42,"x-instana-t-notes":"bob diary"}`},
		{"elapsedMillis prose", ProfileJSON,
			`{"id":42,"elapsedMillis":"alice diary"}`,
			`{"id":42,"elapsedMillis":"bob diary"}`},
		{"video elapsedMillis", ProfileJSON,
			`{"id":42,"video_elapsed_millis":12000}`,
			`{"id":42,"video_elapsed_millis":99000}`},
	} {
		if DiffAs(tc.profile, tc.a, tc.b).Equal {
			t.Errorf("%s: equal, want different (private signal)", tc.name)
		}
	}
	// Positive control: engagement counters still rotate.
	if !Diff(`{"view_count":1}`, `{"view_count":99}`).Equal {
		t.Error("view_count rotation: different, want equal")
	}
}
