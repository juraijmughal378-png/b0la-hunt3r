package signals

import (
	"testing"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
)

// The 2026-12-12 extra modules join the roll-up with the
// same triage discipline: loud verdicts in; rotation /
// clearing good news, probe-refused validation evidence,
// POST tunnelling and unjudgeable shapes out.
func TestCollect20261212ExtraModules(t *testing.T) {
	sess := []models.HeaderRecord{{
		Name: "set-cookie", Present: true,
		Cookies: []models.CookieFlags{{SessionLike: true, Secure: true, HTTPOnly: true, SameSite: "lax"}},
	}}
	plain := []models.HeaderRecord{
		{Name: "content-type", Present: true, Value: "application/json"},
	}
	exchanges := []models.Exchange{
		// sessionfix no-rotation (loud)
		{IdentityLabel: "anonymous", Method: "GET", Status: 200,
			URL: "https://api.example.test/login", ResponseHeaders: sess},
		{IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://api.example.test/login", ResponseHeaders: plain},
		// sessionfix rotation (excluded good news)
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL: "https://api.example.test/api/login", ResponseHeaders: sess},
		// injectmark operator accepted (loud)
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL:          "https://api.example.test/api/auth",
			RequestBody:  `{"user":"admin","password":{"$ne":null}}`,
			ResponseBody: `{"ok":true}`},
		// injectmark probe refused (excluded)
		{IdentityLabel: "alice", Method: "GET", Status: 400,
			URL:          "https://api.example.test/search?q=1%20UNION%20SELECT%20x",
			ResponseBody: `{"error":"invalid"}`},
		// methodoverride mutating tunnel (loud)
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/orders/42?_method=DELETE"},
		// methodoverride POST tunnelling (excluded quiet)
		{IdentityLabel: "bob", Method: "POST", Status: 200,
			URL:            "https://api.example.test/orders/43",
			RequestHeaders: []models.HeaderRecord{{Name: "x-http-method-override", Present: true}}},
	}
	got := Collect(exchanges, nil)
	byModule := map[string][]Signal{}
	for _, s := range got {
		byModule[s.Module] = append(byModule[s.Module], s)
	}
	for _, m := range []string{"sessionfix", "injectmark", "methodoverride"} {
		if len(byModule[m]) == 0 {
			t.Errorf("module %s missing from roll-up: %+v", m, got)
		}
		for _, s := range byModule[m] {
			if !s.Loud {
				t.Errorf("quiet %s signal in roll-up: %+v", m, s)
			}
			if Remediation(s.Module, s.Verdict) == "" {
				t.Errorf("no remediation for %s/%s", s.Module, s.Verdict)
			}
		}
	}
	for _, s := range got {
		switch s.Verdict {
		case "sessionfix_rotation_observed", "sessionfix_token_login",
			"sessionfix_logout_clears", "sessionfix_unjudgeable",
			"injectmark_probe_refused",
			"methodoverride_header_on_post", "methodoverride_safe_tunnel",
			"methodoverride_refused":
			t.Errorf("non-triage verdict in roll-up: %+v", s)
		}
	}
}

// Every module with a remediation entry returns fix text
// distinct from the generic fallback, so a new module
// cannot silently ship without its fix.
func TestRemediationNewModulesDistinct(t *testing.T) {
	generic := Remediation("no-such-module", "")
	for _, m := range []string{
		"raceguard", "amplify", "pathnorm", "csrfguard",
		"cachepoison", "hpp", "grpcguard", "soapguard",
		"ratelimit", "sessionfix", "injectmark", "methodoverride",
	} {
		if got := Remediation(m, ""); got == "" || got == generic {
			t.Errorf("module %s has no distinct remediation", m)
		}
	}
	// Verdict-specific amplify fixes are distinct per verdict.
	seen := map[string]bool{}
	for _, v := range []string{
		"amplify_sensitive_alias", "amplify_large_batch",
		"amplify_many_aliases", "amplify_rest_array_pack", "",
	} {
		got := Remediation("amplify", v)
		if got == "" || seen[got] {
			t.Errorf("amplify/%s remediation not distinct: %q", v, got)
		}
		seen[got] = true
	}
}

// gRPC and SOAP inventories join the roll-up too.
func TestCollectGRPCAndSOAP(t *testing.T) {
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "POST", Status: 200,
			URL: "https://127.0.0.1:50051/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "http://127.0.0.1:8080/services/OrderService?wsdl",
			ResponseBody: `<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"><wsdl:types/></wsdl:definitions>`},
	}
	got := Collect(exchanges, nil)
	byModule := map[string]int{}
	for _, s := range got {
		byModule[s.Module]++
	}
	if byModule["grpcguard"] == 0 || byModule["soapguard"] == 0 {
		t.Fatalf("grpc/soap missing from roll-up: %+v", got)
	}
}

// paramtype and sri loud verdicts join the roll-up;
// quiet structure/integrity shapes stay out.
func TestCollectParamTypeAndSRI(t *testing.T) {
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/users?id[$ne]=1"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL: "https://api.example.test/search?tags[]=a"},
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: `<script src="https://cdn.example.net/lib.js"></script>`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/settings",
			ResponseBody: `<script src="https://cdn.example.net/lib.js" integrity="sha384-AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v"></script>`},
	}
	got := Collect(exchanges, nil)
	byModule := map[string][]Signal{}
	for _, s := range got {
		byModule[s.Module] = append(byModule[s.Module], s)
	}
	if len(byModule["paramtype"]) != 1 || !byModule["paramtype"][0].Loud {
		t.Fatalf("paramtype roll-up = %+v", byModule["paramtype"])
	}
	if len(byModule["sri"]) != 1 || !byModule["sri"][0].Loud {
		t.Fatalf("sri roll-up = %+v", byModule["sri"])
	}
	for _, m := range []string{"paramtype", "sri"} {
		if Remediation(m, byModule[m][0].Verdict) == Remediation("no-such-module", "") {
			t.Fatalf("module %s has no distinct remediation", m)
		}
	}
}

// loginform loud verdicts join the roll-up; clean-form
// inventory stays out.
func TestCollectLoginForm(t *testing.T) {
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/login",
			ResponseBody: `<form action="/login"><input type="password" autocomplete="off"></form>`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/account/login",
			ResponseBody: `<form method="post" action="/login"><input type="password" autocomplete="current-password"></form>`},
	}
	got := Collect(exchanges, nil)
	var lf []Signal
	for _, s := range got {
		if s.Module == "loginform" {
			lf = append(lf, s)
		}
	}
	if len(lf) != 1 || !lf[0].Loud || lf[0].Verdict != "loginform_password_via_get" {
		t.Fatalf("loginform roll-up = %+v", lf)
	}
	if Remediation("loginform", lf[0].Verdict) == Remediation("no-such-module", "") {
		t.Fatal("loginform has no distinct remediation")
	}
}

// frameguard loud verdicts join the roll-up; sandboxed
// inventory stays out.
func TestCollectFrameGuard(t *testing.T) {
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/dashboard",
			ResponseBody: `<iframe src="https://widget.example.net/embed"></iframe>`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/help",
			ResponseBody: `<iframe src="https://docs.example.net/guide" sandbox="allow-scripts"></iframe>`},
	}
	got := Collect(exchanges, nil)
	var fg []Signal
	for _, s := range got {
		if s.Module == "frameguard" {
			fg = append(fg, s)
		}
	}
	if len(fg) != 1 || !fg[0].Loud {
		t.Fatalf("frameguard roll-up = %+v", fg)
	}
	if Remediation("frameguard", fg[0].Verdict) == Remediation("no-such-module", "") {
		t.Fatal("frameguard has no distinct remediation")
	}
}

// referrerleak loud verdicts join the roll-up.
func TestCollectReferrerLeak(t *testing.T) {
	exchanges := []models.Exchange{
		{IdentityLabel: "alice", Method: "GET", Status: 200,
			URL:          "https://app.example.test/reset?reset_token=fixture",
			ResponseBody: `<script src="https://cdn.example.net/lib.js"></script>`},
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:          "https://app.example.test/account?sid=fixture",
			ResponseBody: `<script src="/static/app.js"></script>`},
	}
	got := Collect(exchanges, nil)
	var rl []Signal
	for _, s := range got {
		if s.Module == "referrerleak" {
			rl = append(rl, s)
		}
	}
	if len(rl) != 1 || !rl[0].Loud {
		t.Fatalf("referrerleak roll-up = %+v", rl)
	}
	if Remediation("referrerleak", rl[0].Verdict) == Remediation("no-such-module", "") {
		t.Fatal("referrerleak has no distinct remediation")
	}
}

// Verdict-specific remediation branches for the new
// modules are distinct and non-empty.
func TestRemediationVerdictBranches20261212(t *testing.T) {
	generic := Remediation("no-such-module", "")
	cases := [][2]string{
		{"sri", "sri_mixed_active"},
		{"sri", "sri_script_no_integrity"},
		{"loginform", "loginform_password_via_get"},
		{"frameguard", "frameguard_opaque_src"},
		{"referrerleak", "referrerleak_sensitive_url_cross_origin"},
		{"cookieprefix", "cookieprefix_host_violation"},
		{"cookieprefix", "cookieprefix_secure_violation"},
		{"paramtype", "paramtype_operator_object"},
		{"sessionfix", "sessionfix_no_rotation"},
		{"injectmark", "injectmark_operator_accepted"},
		{"methodoverride", "methodoverride_mutating_tunnel"},
	}
	for _, c := range cases {
		if got := Remediation(c[0], c[1]); got == "" || got == generic {
			t.Errorf("Remediation(%s,%s) = %q", c[0], c[1], got)
		}
	}
	if Remediation("sri", "sri_mixed_active") == Remediation("sri", "") {
		t.Error("sri mixed-active remediation not verdict-specific")
	}
}

// cookieprefix loud verdicts join the roll-up; kept
// contracts and unjudgeable rows stay in the module
// command.
func TestCollectCookiePrefix(t *testing.T) {
	mk := func(c models.CookieFlags) models.Exchange {
		return models.Exchange{
			IdentityLabel: "alice", Method: "POST", Status: 302,
			URL: "https://app.example.test/login",
			ResponseHeaders: []models.HeaderRecord{
				{Name: "set-cookie", Present: true, Cookies: []models.CookieFlags{c}},
			},
		}
	}
	got := Collect([]models.Exchange{
		mk(models.CookieFlags{Prefix: "host", PathPresent: true}),
		mk(models.CookieFlags{Prefix: "secure"}),
		mk(models.CookieFlags{Prefix: "host", Secure: true, PathRoot: true}),
		{IdentityLabel: "bob", Method: "GET", Status: 200,
			URL:             "https://app.example.test/legacy",
			ResponseHeaders: []models.HeaderRecord{{Name: "set-cookie", Present: true}}},
	}, nil)
	var cp []Signal
	for _, s := range got {
		if s.Module == "cookieprefix" {
			cp = append(cp, s)
		}
	}
	if len(cp) != 2 {
		t.Fatalf("cookieprefix roll-up = %+v", cp)
	}
	for _, s := range cp {
		if !s.Loud {
			t.Fatalf("quiet cookieprefix in roll-up: %+v", s)
		}
		if Remediation("cookieprefix", s.Verdict) == Remediation("no-such-module", "") {
			t.Fatal("cookieprefix has no distinct remediation")
		}
	}
	if Remediation("cookieprefix", "cookieprefix_host_violation") ==
		Remediation("cookieprefix", "cookieprefix_secure_violation") {
		t.Fatal("cookieprefix remediation not verdict-specific")
	}
}
