package differ

import (
	"strings"
	"testing"
)

// Week 5 FP-killer residual tests (2026-12-23; audit
// docs/week5-fp-audit.md section 4 items 4-6). Equal cases pin
// the new profile masking; different cases pin the refusals:
// literal entity text vs markup, protected-element whitespace,
// owner/private and bare variant/bucket/host fields, and
// semicolons that are value content. Legacy Diff must still
// report the equal pairs (profile-only, soft200 untouched).

func residualEqual(t *testing.T, profile Profile, cases []struct{ name, a, b string }) {
	t.Helper()
	for _, c := range cases {
		if got := DiffAs(profile, c.a, c.b); !got.Equal {
			t.Errorf("%s: DiffAs(%s) = %+v\n a=%s\n b=%s", c.name, profile,
				got.Differences, NormalizeBodyAs(profile, c.a),
				NormalizeBodyAs(profile, c.b))
		}
	}
}

func residualDifferent(t *testing.T, profile Profile, cases []struct{ name, a, b string }) {
	t.Helper()
	for _, c := range cases {
		if got := DiffAs(profile, c.a, c.b); got.Equal {
			t.Errorf("%s: DiffAs(%s) equal, want different\n a=%s\n b=%s",
				c.name, profile, NormalizeBodyAs(profile, c.a),
				NormalizeBodyAs(profile, c.b))
		}
	}
}

func TestHTMLProfileEntitySpellings(t *testing.T) {
	residualEqual(t, ProfileHTML, []struct{ name, a, b string }{
		{"amp vs bare ampersand in text",
			`<p>Alice private fish &amp; chips</p>`,
			`<p>Alice private fish & chips</p>`},
		{"lt/gt spelling variants stay encoded",
			`<p>Alice private &lt;note&gt; here</p>`,
			`<p>Alice private &#60;note&#x3e; here</p>`},
		{"quot/apos vs raw quotes in text",
			`<p>Alice &quot;private&quot; &#39;note&#39;</p>`,
			`<p>Alice "private" 'note'</p>`},
		{"named entity vs literal character",
			`<p>Alice private &copy; 2026 &mdash; note&hellip;</p>`,
			"<p>Alice private © 2026 — note…</p>"},
		{"numeric entity vs literal character",
			`<p>&#65;lice &#x70;rivate note</p>`,
			`<p>Alice private note</p>`},
		{"nbsp entity vs literal non-breaking space",
			`<p>Alice&nbsp;private note</p>`,
			"<p>Alice\u00a0private note</p>"},
		{"amp in attribute query vs bare ampersand",
			`<a href="/orders/42?view=full&amp;tab=items">Alice private order</a>`,
			`<a href="/orders/42?view=full&tab=items">Alice private order</a>`},
		{"quot entity in attribute value",
			`<p title="Alice &quot;private&quot; note">Alice</p>`,
			`<p title="Alice &#34;private&#x22; note">Alice</p>`},
		{"unknown entity vs its literal spelling",
			`<p>Alice private &foobar; note</p>`,
			`<p>Alice private &amp;foobar; note</p>`},
		{"entity spellings inside pre",
			`<pre>Alice &amp; bob&#39;s private</pre>`,
			`<pre>Alice & bob's private</pre>`},
		{"entity spellings inside textarea",
			`<textarea>Alice &lt;private&gt; &amp; note</textarea>`,
			`<textarea>Alice &#60;private&#62; & note</textarea>`},
		{"legacy-prefix reference renders as a parser renders it",
			`<p>Alice private &notit; note</p>`,
			"<p>Alice private ¬it; note</p>"},
	})
	residualDifferent(t, ProfileHTML, []struct{ name, a, b string }{
		{"literal lt text is not markup",
			`<p>&lt;b&gt;Alice private&lt;/b&gt;</p>`,
			`<p><b>Alice private</b></p>`},
		{"literal entity text is not the character",
			`<p>Alice private &amp;copy; note</p>`,
			`<p>Alice private &copy; note</p>`},
		{"literal amp text is not an ampersand",
			`<p>Alice private &amp;amp; note</p>`,
			`<p>Alice private &amp; note</p>`},
		{"nbsp is not a plain space",
			`<p>Alice&nbsp;private note</p>`,
			`<p>Alice private note</p>`},
		{"private word differs under entity rotation",
			`<p>Alice &amp; private balance 1250</p>`,
			`<p>Bob & private balance 1250</p>`},
		{"entities are not decoded in script",
			`<script>var note = "alice &amp; bob";</script>`,
			`<script>var note = "alice & bob";</script>`},
		{"entities are not decoded in comments",
			`<body><!-- alice &amp; bob --><p>Alice private</p></body>`,
			`<body><!-- alice & bob --><p>Alice private</p></body>`},
		{"semicolon-less legacy entity refused",
			`<p>Alice private &copy note</p>`,
			`<p>Alice private © note</p>`},
		{"numeric control reference refused",
			`<p>Alice private &#0; note</p>`,
			"<p>Alice private \uFFFD note</p>"},
		{"c1 numeric reference refused (windows-1252 remap)",
			`<p>Alice private &#128; note</p>`,
			`<p>Alice private € note</p>`},
		{"attribute whitespace is not collapsed",
			`<p title="Alice  private note">Alice</p>`,
			`<p title="Alice private note">Alice</p>`},
	})
	// Profile-only: legacy Diff still sees the spellings.
	if Diff(`<p>Alice &amp; bob</p>`, `<p>Alice & bob</p>`).Equal {
		t.Error("legacy Diff must not gain entity canonicalisation")
	}
}

func TestHTMLProfileTextNodeWhitespace(t *testing.T) {
	residualEqual(t, ProfileHTML, []struct{ name, a, b string }{
		{"runs inside a text node collapse",
			"<p>Alice   private\n\t note    here</p>",
			`<p>Alice private note here</p>`},
		{"block-edge padding trims",
			"<div>\n  Alice private note\n</div>",
			`<div>Alice private note</div>`},
		{"entity-spelled spaces collapse like spaces",
			`<p>Alice&#32;&#32;private&#9;note</p>`,
			`<p>Alice private note</p>`},
		{"whitespace-only node between tags drops",
			"<body><p>Alice private</p>   <p>note</p></body>",
			`<body><p>Alice private</p><p>note</p></body>`},
		{"collapse beside inline markup keeps one space",
			`<p>Alice <b>private</b>   note</p>`,
			`<p>Alice <b>private</b> note</p>`},
	})
	residualDifferent(t, ProfileHTML, []struct{ name, a, b string }{
		{"pre whitespace is content",
			"<pre>Alice  private\n  note</pre>",
			`<pre>Alice private note</pre>`},
		{"textarea whitespace is its value",
			"<textarea>Alice  private\n  note</textarea>",
			`<textarea>Alice private note</textarea>`},
		{"script whitespace is program text",
			`<script>var note = "alice  private";</script>`,
			`<script>var note = "alice private";</script>`},
		{"style whitespace is not collapsed",
			`<style>.x::after { content: "alice  private"; }</style>`,
			`<style>.x::after { content: "alice private"; }</style>`},
		{"space between inline elements renders",
			`<p><span>Alice</span> <span>private</span></p>`,
			`<p><span>Alice</span><span>private</span></p>`},
		{"private word differs under whitespace rotation",
			"<p>Alice   private balance 1250</p>",
			`<p>Bob private balance 1250</p>`},
		{"nested markup in pre stays markup",
			`<pre><b>Alice</b>  private</pre>`,
			`<pre>&lt;b&gt;Alice&lt;/b&gt;  private</pre>`},
	})
	if Diff("<p>Alice   private</p>", `<p>Alice private</p>`).Equal {
		t.Error("legacy Diff must not gain text-node collapsing")
	}
}

func TestJSONProfileExperimentAndHostFields(t *testing.T) {
	residualEqual(t, ProfileJSON, []struct{ name, a, b string }{
		{"ab test variant and feature flag bucket",
			`{"id":42,"note":"alice diary","ab_test_variant":"control","feature_flag_bucket":17}`,
			`{"id":42,"note":"alice diary","ab_test_variant":"treatment","feature_flag_bucket":83}`},
		{"experiment arm, traffic bucket, camelCase spellings",
			`{"id":42,"experimentArm":"a","trafficBucket":3,"featureFlagVariant":"on"}`,
			`{"id":42,"experimentArm":"b","trafficBucket":91,"featureFlagVariant":"off"}`},
		{"assignment child of experiment object, name stays",
			`{"id":42,"experiment":{"name":"checkout","variant":"control","bucket":5}}`,
			`{"id":42,"experiment":{"name":"checkout","variant":"treatment","bucket":64}}`},
		{"server and pod hostname in error body",
			`{"error":"upstream failed","id":42,"server_hostname":"web-3","pod_name":"api-7f9c-x1"}`,
			`{"error":"upstream failed","id":42,"server_hostname":"web-9","pod_name":"api-2b8d-y2"}`},
		{"hostname spellings and nested pod name",
			`{"id":42,"hostName":"web-3","pod":{"name":"api-7f9c","namespace":"prod"}}`,
			`{"id":42,"hostName":"web-9","pod":{"name":"api-2b8d","namespace":"prod"}}`},
		{"nested server host",
			`{"id":42,"server":{"host":"web-3","region":"eu"}}`,
			`{"id":42,"server":{"host":"web-9","region":"eu"}}`},
	})
	residualDifferent(t, ProfileJSON, []struct{ name, a, b string }{
		{"owner and private variant fields are never masked",
			`{"id":42,"owner_variant":"alice","private_experiment_variant":"x"}`,
			`{"id":42,"owner_variant":"bob","private_experiment_variant":"y"}`},
		{"bare variant and bucket are content",
			`{"id":42,"variant":"red-shoe","bucket":"alice-uploads"}`,
			`{"id":42,"variant":"blue-shoe","bucket":"bob-uploads"}`},
		{"experiment record and flag entitlement are content",
			`{"id":42,"experiment":"alice lab result","feature_flag_new_ui":true}`,
			`{"id":42,"experiment":"bob lab result","feature_flag_new_ui":false}`},
		{"variant notes are private content",
			`{"id":42,"ab_test_variant_notes":"alice prefers control"}`,
			`{"id":42,"ab_test_variant_notes":"bob prefers treatment"}`},
		{"owner/private/tenant hostname is an asset, not metadata",
			`{"id":42,"owner_hostname":"alice-laptop","tenant_pod_name":"alice-pod"}`,
			`{"id":42,"owner_hostname":"bob-laptop","tenant_pod_name":"bob-pod"}`},
		{"host person and server id are identity",
			`{"id":42,"host":"alice","server_id":"srv-1","instance_id":"i-aaa"}`,
			`{"id":42,"host":"bob","server_id":"srv-2","instance_id":"i-bbb"}`},
		{"nested owner name and host name are people",
			`{"id":42,"owner":{"name":"alice"},"host":{"name":"carol"}}`,
			`{"id":42,"owner":{"name":"bob"},"host":{"name":"dave"}}`},
		{"absent variant vs present, empty hostname vs present",
			`{"id":42,"hostname":""}`,
			`{"id":42,"hostname":"web-3","ab_test_variant":"control"}`},
		{"bool assignment state is preserved",
			`{"id":42,"ab_test_variant":true}`,
			`{"id":42,"ab_test_variant":false}`},
		{"private note differs under assignment rotation",
			`{"id":42,"note":"alice diary","ab_test_variant":"control","pod_name":"api-1"}`,
			`{"id":42,"note":"bob diary","ab_test_variant":"treatment","pod_name":"api-2"}`},
		{"canary in hostname field is preserved",
			`{"id":42,"hostname":"b0la-canary-0123456789abcdef0123456789abcdef"}`,
			`{"id":42,"hostname":"web-3"}`},
		{"container under assignment/hostname key is not collapsed",
			`{"id":42,"hostname":{"asset":"alice-laptop"},"ab_test_variant":{"note":"alice"}}`,
			`{"id":42,"hostname":{"asset":"bob-laptop"},"ab_test_variant":{"note":"bob"}}`},
		{"owner/private parent object refuses the mask",
			`{"id":42,"owner":{"ab_test_variant":"x"},"private":{"pod_name":"alice-pod"}}`,
			`{"id":42,"owner":{"ab_test_variant":"y"},"private":{"pod_name":"bob-pod"}}`},
	})
	// Placeholders name the class; values never leak.
	norm := NormalizeBodyAs(ProfileJSON,
		`{"ab_test_variant":"control-arm","pod_name":"api-7f9c"}`)
	for _, want := range []string{MaskExperiment, MaskHost} {
		if !strings.Contains(norm, want) {
			t.Errorf("normalised %s missing placeholder %s", norm, want)
		}
	}
	for _, leak := range []string{"control-arm", "api-7f9c"} {
		if strings.Contains(norm, leak) {
			t.Errorf("normalised %s leaks %q", norm, leak)
		}
	}
	if Diff(`{"id":42,"ab_test_variant":"a"}`, `{"id":42,"ab_test_variant":"b"}`).Equal {
		t.Error("legacy Diff must not gain experiment masking")
	}
	// JSON-only: the same names in a form body are submitted
	// data and stay content.
	residualDifferent(t, ProfileForm, []struct{ name, a, b string }{
		{"form experiment/host fields are not masked",
			`id=42&ab_test_variant=control&hostname=web-3`,
			`id=42&ab_test_variant=treatment&hostname=web-9`},
	})
}

func TestFormProfileSemicolonSeparator(t *testing.T) {
	residualEqual(t, ProfileForm, []struct{ name, a, b string }{
		{"semicolon separator with order and csrf rotation",
			`id=42;note=alice+diary&csrf_token=tok111`,
			`csrf_token=tok222&note=alice+diary;id=42`},
		{"semicolon before rotating fields",
			`id=42;request_id=r1;utm_campaign=spring`,
			`id=42;request_id=r2;utm_campaign=summer`},
		{"mixed separators and duplicate order",
			`id=42;tag=rent&tag=receipt;csrf_token=tok111`,
			`tag=receipt;id=42&csrf_token=tok222;tag=rent`},
		{"empty semicolon segments are skipped",
			`id=42;;note=alice+diary`,
			`note=alice+diary&id=42`},
	})
	residualDifferent(t, ProfileForm, []struct{ name, a, b string }{
		{"object id still signal with semicolon separator",
			`id=42;note=private+diary`, `id=43;note=private+diary`},
		{"semicolon inside a value is content",
			`id=42&note=alice;private`,
			`id=42&note=alice;public`},
		{"encoded semicolon value vs separate field",
			`id=42&note=alice%3Bsecretword`,
			`id=42&note=alice&secretword`},
		{"private value differs under semicolon rotation",
			`id=42;note=alice+diary;csrf_token=tok111`,
			`id=42;note=bob+diary;csrf_token=tok222`},
		{"semicolon before a numeric key is value content",
			`id=42&note=alice;123=456`,
			`id=42&note=alice;123=789`},
		{"trailing semicolon is value content",
			`id=42&note=alice;`,
			`id=42&note=alice`},
	})
	if Diff(`id=42;note=alice`, `note=alice&id=42`).Equal {
		t.Error("legacy Diff must not gain semicolon splitting")
	}
}
