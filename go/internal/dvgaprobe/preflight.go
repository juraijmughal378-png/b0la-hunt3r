package dvgaprobe

import (
	"net/url"
	"strconv"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/canary"
)

// Preflight is the operator-attested half of the DVGA
// run checklist (docs/graphql-confirmation-prep.md §0).
// These are facts the probe cannot observe — that the
// run is authorised, that DVGA was started by the
// operator bound to loopback, that the accounts are
// disposable — so they are explicit attestations, never
// inferred from flags that merely name a target. The
// config-derived half (endpoint scope, distinct
// identities, marker shape) is checked by
// ValidatePreflight from the Config itself.
type Preflight struct {
	// AuthorisedLab: written authorisation / lab terms
	// cover this target, both identities, the
	// unauthenticated leg, and state-changing mutations.
	AuthorisedLab bool `json:"authorised_lab"`
	// OperatorStartedLoopback: the operator started
	// DVGA themselves bound to loopback only and it is
	// not exposed to any network. DVGA carries command
	// injection by design; the probe never starts it.
	OperatorStartedLoopback bool `json:"operator_started_loopback"`
	// WritesInScope: editPaste/deletePaste legs are in
	// scope (read-only authorisation means no run).
	WritesInScope bool `json:"writes_in_scope"`
	// DisposableAccounts: owner and accessed-as are
	// provisioned test accounts holding no real user
	// data; only fresh canary pastes are planted.
	DisposableAccounts bool `json:"disposable_accounts"`
	// CleanupAccepted: planted pastes are deleted as
	// owner after judging and cleanup_verified is
	// checked; leftovers are removed by the operator.
	CleanupAccepted bool `json:"cleanup_accepted"`
}

// PreflightItem is one checklist row.
type PreflightItem struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// PreflightReport is the full checklist verdict.
// Ready is true only when every item passes; Missing
// lists the failing item IDs in checklist order.
type PreflightReport struct {
	Ready   bool            `json:"ready"`
	Items   []PreflightItem `json:"items"`
	Missing []string        `json:"missing,omitempty"`
}

// endpointCheck is the one endpoint shape/scope rule
// shared by ValidatePreflight and Run, so a Ready
// checklist can never describe an endpoint Run refuses
// (or vice versa).
type endpointCheck struct {
	hostname    string
	wellFormed  bool
	loopback    bool
	allowlisted bool
}

// checkEndpoint judges endpoint shape and scope without
// traffic. Well-formed means: http(s), a non-empty
// hostname (an empty host matched by an empty allowlist
// entry was wave16A's scope bypass — "http://:5013"
// dials localhost while claiming an allowlist
// override), a dialable port if one is spelled
// (1-65535; a trailing colon is an empty port, not a
// default), no userinfo (empty "@" included), no query
// or fragment (empty "?" / "#" delimiters included —
// the checklist claims none is carried), and no raw
// whitespace/control characters. Scope is loopback, or
// an exact-hostname allowlist match: entries are
// trimmed and case-folded, but empty, wildcard,
// host:port and URL-shaped entries never match.
func checkEndpoint(endpoint string, allowHosts []string) endpointCheck {
	u, err := url.Parse(endpoint)
	if err != nil {
		return endpointCheck{}
	}
	ep := endpointCheck{hostname: u.Hostname()}
	wellFormed := (u.Scheme == "http" || u.Scheme == "https") &&
		ep.hostname != "" && u.Opaque == "" &&
		u.User == nil && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && !strings.Contains(endpoint, "#")
	for i := 0; i < len(endpoint); i++ {
		if c := endpoint[i]; c <= 0x20 || c == 0x7f {
			wellFormed = false
		}
	}
	if port := u.Port(); port != "" {
		n, perr := strconv.Atoi(port)
		if perr != nil || n < 1 || n > 65535 {
			wellFormed = false
		}
	} else if strings.HasSuffix(u.Host, ":") {
		wellFormed = false
	}
	ep.wellFormed = wellFormed
	if !wellFormed {
		return ep
	}
	ep.loopback = isLoopbackHost(ep.hostname)
	if !ep.loopback {
		for _, h := range allowHosts {
			if entry := strings.TrimSpace(h); entry != "" &&
				strings.EqualFold(entry, ep.hostname) {
				ep.allowlisted = true
			}
		}
	}
	return ep
}

// ValidatePreflight evaluates the whole checklist
// without sending any traffic. Run enforces it when
// Config.RequirePreflight is set; callers may also use
// it standalone to show the operator what is missing
// before a run is attempted.
func ValidatePreflight(cfg Config) PreflightReport {
	var items []PreflightItem
	add := func(id string, ok bool, detail string) {
		items = append(items, PreflightItem{ID: id, OK: ok, Detail: detail})
	}

	ep := checkEndpoint(cfg.Endpoint, cfg.AllowHosts)
	if ep.wellFormed {
		add("endpoint_well_formed", true,
			"http(s) endpoint with a hostname, a valid port if present, and no userinfo, query or fragment")
	} else {
		add("endpoint_well_formed", false,
			"endpoint must be an http(s) URL with a hostname, a valid port if present, and no userinfo, query or fragment")
	}

	switch {
	case !ep.wellFormed:
		add("endpoint_loopback_or_allowlisted", false,
			"endpoint not well-formed; scope cannot be judged")
	case ep.loopback:
		add("endpoint_loopback_or_allowlisted", true,
			"endpoint host is loopback")
	case ep.allowlisted:
		add("endpoint_loopback_or_allowlisted", true,
			"endpoint host is NOT loopback; accepted only via explicit allowlist override (e.g. container bridge) — operator attests it is not network-exposed")
	default:
		add("endpoint_loopback_or_allowlisted", false,
			"endpoint host is not loopback and not allowlisted; DVGA must run loopback-only")
	}

	add("marker_well_formed", canary.Valid(cfg.Marker),
		"registered canary marker is well-formed (planted pastes mint fresh markers in-run)")

	add("identities_distinct_named",
		distinctNamedIdentities(cfg.Owner.Label, cfg.As.Label),
		"owner and accessed-as are distinct named identities (printable labels, distinct as rendered — invisible format characters and confusable spellings do not manufacture distinction, and labels carry no leg-reason delimiters)")
	add("identities_distinct_auth",
		validAuthHeaders(cfg.Owner.Headers) &&
			validAuthHeaders(cfg.As.Headers) &&
			!headersEqual(cfg.Owner.Headers, cfg.As.Headers),
		"identities carry distinct non-empty auth material as it reaches the wire (canonical names, scheme/whitespace-folded values, wire-ineffective headers like Host/Content-Type not counted; two labels for one account prove nothing)")
	add("anonymous_label_reserved",
		!reservedAnonymousLabel(cfg.Owner.Label, cfg.As.Label),
		"neither identity uses the reserved \"anonymous\" label of the unauthenticated leg (format-character and confusable spellings included)")
	add("anonymous_leg_planned", true,
		"every path is also judged unauthenticated (no auth headers) so disclosure is not mislabelled cross-account BOLA")

	pf := cfg.Preflight
	add("authorised_lab", pf.AuthorisedLab,
		"operator attests authorisation/lab terms cover target, identities, anonymous leg and mutations")
	add("operator_started_loopback", pf.OperatorStartedLoopback,
		"operator attests they started DVGA bound to loopback only, not network-exposed (command injection by design; probe never starts it)")
	add("writes_in_scope", pf.WritesInScope,
		"operator attests edit/delete legs are in scope")
	add("disposable_accounts", pf.DisposableAccounts,
		"operator attests both accounts are disposable provisioned test accounts with no real user data")
	add("cleanup_accepted", pf.CleanupAccepted,
		"operator accepts owner-side cleanup of planted pastes and will check cleanup_verified")

	rep := PreflightReport{Items: items, Ready: true}
	for _, item := range items {
		if !item.OK {
			rep.Ready = false
			rep.Missing = append(rep.Missing, item.ID)
		}
	}
	return rep
}
