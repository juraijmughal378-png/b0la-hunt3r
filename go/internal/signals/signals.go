// Package signals is the unified signal roll-up over every
// recordings-side inventory module: the integration build
// of 2026-12-08, chosen by the assistant when the user
// delegated the steering ("okai wo karo jo tom chata ho").
//
// B0LA-HUNT3R now carries a shelf of single-axis inventory
// modules — actionlevel, versiondrift, adminpath, fieldvis,
// tenantid, redirect, enumeration, errorleak, methodmix,
// existoracle, grants, secondpath, xloc, plus the
// spec-side shadow and bulk. Each answers one question well
// and prints its own report. An operator triaging a target
// should not have to run fifteen commands and merge the
// output by eye: this package runs them all over the same
// recordings and rolls the non-quiet verdicts into one
// list, loudest first.
//
// A signal is loud when its verdict is the module's
// strongest shape — the one that most deserves a Week 3
// probe: a cross-identity write that succeeded, a
// privileged route with no refusal, an external redirect
// followed by a 3xx, a grant outliving revocation. Lesser
// verdicts (inconclusive, client-supplied, spread) are
// included but ranked below. Quiet verdicts — refused,
// uniform, generic, checked — are omitted: the roll-up is
// a triage list, not a transcript. Each module's own
// command still prints its full inventory.
//
// Signals are signals, not findings — the standing rule of
// every module rolled up here. The roll-up adds no new
// evidence and confirms nothing; it orders the questions
// the Week 3 replay engine and Week 4 oracle will answer.
// Detail lines are each module's own, carried verbatim.
//
// Guardrails: pure and offline, recorded exchanges (and an
// optional parsed spec for shadow/bulk) only, no network
// I/O, inputs never mutated.
package signals

import (
	"fmt"
	"sort"
	"strings"

	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/actionlevel"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/adminpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/amplify"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/apicost"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/apikeyleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bizflow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/bulk"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cachedeception"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cachepoison"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/captchaguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/chainleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cookieprefix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/corspreflight"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/cspguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/csrfguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/csvguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/debugpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/deserial"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/dirlisting"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/domsink"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/enumeration"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/errorleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/existoracle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/fieldvis"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/frameguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/grants"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/graphql"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/grpcguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/headerpolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/hostinject"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/hpp"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/injectmark"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/isolationguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jslib"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jsonpguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/jwtalg"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/loginform"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/loginthrottle"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/methodmix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/methodoverride"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/models"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/oauth"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/otpguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pageable"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/paramtype"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/passwordpolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/pathnorm"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/piileak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/postmessageguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/protopollution"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/raceguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ratelimit"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/rebind"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/recovery"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/redirect"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/referrerleak"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/safetypolicy"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/samlguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/searchfilter"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/secondpath"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sensitivefile"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sessionfix"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/shadow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/signedurl"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/smuggleguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/soapguard"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/sri"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/ssrf"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/tenantid"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/upload"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/versiondrift"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/webhook"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/websocket"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/workflow"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/xloc"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/xxe"
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/zombieapi"
)

// Signal is one non-quiet verdict from one inventory
// module, normalised for triage.
type Signal struct {
	Module  string
	Verdict string
	Subject string
	Detail  string
	Loud    bool
}

// Collect runs every recordings-side inventory over the
// exchanges and rolls up the non-quiet verdicts, loud
// first, then module, then subject. When spec is non-nil,
// the spec-side shadow and bulk inventories join the
// roll-up.
func Collect(exchanges []models.Exchange, spec map[string]any) []Signal {
	out := []Signal{}
	add := func(module, verdict, subject, detail string, loud bool) {
		out = append(out, Signal{Module: module, Verdict: verdict, Subject: subject, Detail: detail, Loud: loud})
	}

	for _, f := range actionlevel.Analyze(exchanges) {
		switch f.Verdict {
		case actionlevel.VerdictCrossWriteSucceeded:
			add("actionlevel", f.Verdict, f.Template, f.Detail(), true)
		case actionlevel.VerdictCrossWriteInconclusive:
			add("actionlevel", f.Verdict, f.Template, f.Detail(), false)
		}
	}
	for _, f := range versiondrift.Analyze(exchanges) {
		if f.Verdict == versiondrift.VerdictAsymmetry {
			add("versiondrift", f.Verdict, f.Template, f.Detail(), true)
		}
	}
	for _, r := range adminpath.Analyze(exchanges) {
		switch r.Verdict {
		case adminpath.VerdictOpen:
			add("adminpath", r.Verdict, r.Template, r.Detail(), true)
		case adminpath.VerdictInconclusive:
			add("adminpath", r.Verdict, r.Template, r.Detail(), false)
		}
	}
	for _, t := range fieldvis.Analyze(exchanges) {
		switch t.Verdict {
		case fieldvis.VerdictSensitive:
			add("fieldvis", t.Verdict, t.Method+" "+t.Template, t.Detail(), true)
		case fieldvis.VerdictDiffers:
			add("fieldvis", t.Verdict, t.Method+" "+t.Template, t.Detail(), false)
		}
	}
	for _, e := range tenantid.Analyze(exchanges) {
		switch e.Verdict {
		case tenantid.VerdictVaries:
			add("tenantid", e.Verdict, e.Template+" "+e.Field, e.Detail(), true)
		case tenantid.VerdictClientSupplied:
			add("tenantid", e.Verdict, e.Template+" "+e.Field, e.Detail(), false)
		}
	}
	for _, e := range redirect.Analyze(exchanges) {
		switch e.Verdict {
		case redirect.VerdictExternalObserved:
			add("redirect", e.Verdict, e.Template+" "+e.Param, e.Detail(), true)
		case redirect.VerdictExternalSent:
			add("redirect", e.Verdict, e.Template+" "+e.Param, e.Detail(), false)
		}
	}
	for _, e := range enumeration.Analyze(exchanges) {
		switch e.Verdict {
		case enumeration.VerdictWalk:
			add("enumeration", e.Verdict, e.Identity+" "+e.Family, e.Detail(), true)
		case enumeration.VerdictSpread:
			add("enumeration", e.Verdict, e.Identity+" "+e.Family, e.Detail(), false)
		}
	}
	for _, e := range errorleak.Analyze(exchanges) {
		if e.Verdict == errorleak.VerdictLeak {
			add("errorleak", e.Verdict, e.Template, e.Detail(), true)
		}
	}
	for _, e := range methodmix.Analyze(exchanges) {
		switch e.Verdict {
		case methodmix.VerdictAsymmetry:
			add("methodmix", e.Verdict, e.Template, e.Detail(), true)
		case methodmix.VerdictOpen:
			add("methodmix", e.Verdict, e.Template, e.Detail(), false)
		}
	}
	for _, e := range chainleak.Analyze(exchanges) {
		switch e.Verdict {
		case chainleak.VerdictServed:
			add("chainleak", e.Verdict, e.Template, e.Detail(), true)
		case chainleak.VerdictInconclusive:
			add("chainleak", e.Verdict, e.Template, e.Detail(), false)
		}
	}
	for _, e := range workflow.Analyze(exchanges) {
		switch e.Verdict {
		case workflow.VerdictCrossServed:
			add("workflow", e.Verdict, e.Template, e.Detail(), true)
		case workflow.VerdictServed:
			add("workflow", e.Verdict, e.Template, e.Detail(), false)
		}
	}
	for _, e := range rebind.Analyze(exchanges) {
		switch e.Verdict {
		case rebind.VerdictCrossServed:
			add("rebind", e.Verdict, e.Method+" "+e.Template+" "+e.Field, e.Detail(), true)
		case rebind.VerdictCrossInconclusive, rebind.VerdictUnknownServed:
			add("rebind", e.Verdict, e.Method+" "+e.Template+" "+e.Field, e.Detail(), false)
		}
	}
	for _, a := range existoracle.Analyze(exchanges) {
		if a.Verdict == existoracle.VerdictStatusSplit || a.Verdict == existoracle.VerdictBodySplit {
			add("existoracle", a.Verdict, a.Method+" "+a.Template, a.Detail(), true)
		}
	}
	for _, g := range grants.Analyze(exchanges) {
		switch g.Verdict {
		case grants.VerdictOutlivesRevocation:
			add("grants", g.Verdict, g.Endpoint, g.Detail(), true)
		case grants.VerdictUnvalidated:
			add("grants", g.Verdict, g.Endpoint, g.Detail(), false)
		}
	}
	for _, f := range secondpath.Analyze(exchanges) {
		if f.Verdict == secondpath.VerdictUnchecked {
			add("secondpath", f.Verdict, f.Primary, f.Detail(), false)
		}
	}
	for _, e := range graphql.Analyze(exchanges) {
		switch e.Verdict {
		case graphql.VerdictCrossIDServed, graphql.VerdictIntrospectionServed:
			add("graphql", e.Verdict, e.Operation+" "+e.RootField, e.Detail(), true)
		case graphql.VerdictSensitiveServed, graphql.VerdictMutationMulti:
			add("graphql", e.Verdict, e.Operation+" "+e.RootField, e.Detail(), false)
		}
	}
	for _, e := range safetypolicy.Analyze(exchanges, nil) {
		switch e.Verdict {
		case safetypolicy.VerdictCredentialCrossHost, safetypolicy.VerdictCredentialHeader,
			safetypolicy.VerdictSecretInURL,
			safetypolicy.VerdictRedirectLeavesScope, safetypolicy.VerdictDestructiveWrite:
			add("safetypolicy", e.Verdict, e.Subject, e.Detail(), true)
		case safetypolicy.VerdictScopeEscape, safetypolicy.VerdictUnsafeWrite:
			add("safetypolicy", e.Verdict, e.Subject, e.Detail(), false)
		}
	}
	for _, e := range websocket.Analyze(exchanges) {
		switch e.Verdict {
		case websocket.VerdictPlaintextWS, websocket.VerdictTokenInURL:
			add("websocket", e.Verdict, e.Endpoint, e.Detail(), true)
		case websocket.VerdictCrossIdentityServed:
			add("websocket", e.Verdict, e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range recovery.Analyze(exchanges) {
		switch e.Verdict {
		case recovery.VerdictResetTokenInResponse, recovery.VerdictResetTokenInURL,
			recovery.VerdictEnumerationSplit:
			add("recovery", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case recovery.VerdictServedCrossIdentity:
			add("recovery", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range upload.Analyze(exchanges) {
		switch e.Verdict {
		case upload.VerdictExecutableUploadServed, upload.VerdictTraversalFilenameServed:
			add("upload", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case upload.VerdictSVGUploadServed:
			add("upload", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range loginthrottle.Analyze(exchanges) {
		if e.Verdict == loginthrottle.VerdictNoThrottleObserved {
			add("loginthrottle", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		}
	}
	for _, e := range ssrf.Analyze(exchanges) {
		switch e.Verdict {
		case ssrf.VerdictMetadataEndpointReferenced, ssrf.VerdictInternalHostReferenced:
			add("ssrf", e.Verdict, e.Method+" "+e.Endpoint+" "+e.Param, e.Detail(), true)
		case ssrf.VerdictURLParamServed:
			add("ssrf", e.Verdict, e.Method+" "+e.Endpoint+" "+e.Param, e.Detail(), false)
		}
	}
	for _, e := range debugpath.Analyze(exchanges) {
		if e.Verdict == debugpath.VerdictServed {
			add("debugpath", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		}
	}
	for _, e := range xxe.Analyze(exchanges) {
		if e.Verdict == xxe.VerdictExternalEntityServed {
			add("xxe", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		}
	}
	for _, e := range deserial.Analyze(exchanges) {
		if e.Verdict == deserial.VerdictDeserializationMarkerServed {
			add("deserial", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		}
	}
	for _, e := range apikeyleak.Analyze(exchanges) {
		switch e.Verdict {
		case apikeyleak.VerdictCrossIdentityServed, apikeyleak.VerdictPublicExposure,
			apikeyleak.VerdictErrorResponse, apikeyleak.VerdictURLServed:
			add("apikeyleak", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case apikeyleak.VerdictResponseBody:
			add("apikeyleak", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range corspreflight.Analyze(exchanges) {
		switch e.Verdict {
		case corspreflight.VerdictOriginParamReflected:
			add("corspreflight", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case corspreflight.VerdictPreflightServedMultiIdentity:
			add("corspreflight", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range sensitivefile.Analyze(exchanges) {
		if e.Verdict == sensitivefile.VerdictServed {
			add("sensitivefile", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		}
	}
	for _, e := range cachedeception.Analyze(exchanges) {
		switch e.Verdict {
		case cachedeception.VerdictPrivateWithStaticSuffixServed:
			add("cachedeception", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case cachedeception.VerdictStaticSuffixServed:
			add("cachedeception", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range oauth.Analyze(exchanges) {
		switch e.Verdict {
		case oauth.VerdictImplicitFlowServed, oauth.VerdictExternalRedirectURIServed:
			add("oauth", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case oauth.VerdictPKCEMissingServed:
			add("oauth", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range jwtalg.Analyze(exchanges) {
		switch e.Verdict {
		case jwtalg.VerdictAlgNoneServed, jwtalg.VerdictKidInjectionShapedServed:
			add("jwtalg", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		}
	}
	for _, e := range hostinject.Analyze(exchanges) {
		switch e.Verdict {
		case hostinject.VerdictHostParamServed, hostinject.VerdictUserinfoURLServed:
			add("hostinject", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range protopollution.Analyze(exchanges) {
		if e.Verdict == protopollution.VerdictProtoKeyServed {
			add("protopollution", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range apicost.Analyze(exchanges) {
		switch e.Verdict {
		case apicost.VerdictLargePageServed, apicost.VerdictUnpaginatedListServed,
			apicost.VerdictExpensiveGraphQLServe:
			add("apicost", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case apicost.VerdictLargeResponseServed, apicost.VerdictRepeatedExpensive:
			add("apicost", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range webhook.Analyze(exchanges) {
		switch e.Verdict {
		case webhook.VerdictMetadataCallback, webhook.VerdictInternalCallback:
			add("webhook", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case webhook.VerdictCrossIdentityServed, webhook.VerdictUnsignedLookingServe:
			add("webhook", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range signedurl.Analyze(exchanges) {
		switch e.Verdict {
		case signedurl.VerdictLongLived:
			add("signedurl", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		case signedurl.VerdictNoExpiry, signedurl.VerdictExtended:
			add("signedurl", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range zombieapi.Analyze(exchanges) {
		switch e.Verdict {
		case zombieapi.VerdictDeprecatedServed, zombieapi.VerdictOldVersionServed:
			add("zombieapi", e.Verdict, strings.Join(e.Methods, ",")+" "+e.Template, e.Detail(), true)
		case zombieapi.VerdictNonProdHost:
			add("zombieapi", e.Verdict, strings.Join(e.Methods, ",")+" "+e.Template, e.Detail(), false)
		}
	}
	for _, e := range bizflow.Analyze(exchanges) {
		switch e.Verdict {
		case bizflow.VerdictClientPriced, bizflow.VerdictNegativeQty, bizflow.VerdictStepSkip:
			add("bizflow", e.Verdict, e.Method+" "+e.Flow+" "+e.Template, e.Detail(), true)
		case bizflow.VerdictRepeatedUse:
			add("bizflow", e.Verdict, e.Method+" "+e.Flow+" "+e.Template, e.Detail(), bizflow.IsOneTime(e.Flow))
		case bizflow.VerdictDistributedUse:
			add("bizflow", e.Verdict, e.Method+" "+e.Flow+" "+e.Template, e.Detail(), bizflow.IsOneTime(e.Flow))
		case bizflow.VerdictSensitiveFlow:
			add("bizflow", e.Verdict, e.Method+" "+e.Flow+" "+e.Template, e.Detail(), false)
		}
	}
	for _, e := range pageable.Analyze(exchanges) {
		switch e.Verdict {
		case pageable.VerdictLargePage, pageable.VerdictDeepOffset, pageable.VerdictLargeBody:
			add("pageable", e.Verdict, e.Method+" "+e.Template, e.Detail(), true)
		case pageable.VerdictListUnpaged:
			add("pageable", e.Verdict, e.Method+" "+e.Template, e.Detail(), false)
		}
	}
	for _, e := range piileak.Analyze(exchanges) {
		add("piileak", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range searchfilter.Analyze(exchanges) {
		switch e.Verdict {
		case searchfilter.VerdictDeepFilter, searchfilter.VerdictWildcard:
			add("searchfilter", e.Verdict, e.Method+" "+e.Template, e.Detail(), true)
		case searchfilter.VerdictEndpoint, searchfilter.VerdictSort:
			add("searchfilter", e.Verdict, e.Method+" "+e.Template, e.Detail(), false)
		}
	}
	for _, e := range headerpolicy.Analyze(exchanges) {
		switch e.Verdict {
		case headerpolicy.VerdictPrivatePublicCache, headerpolicy.VerdictPrivateSharedCache,
			headerpolicy.VerdictCORSWildcardCreds, headerpolicy.VerdictCORSNullOriginCreds,
			headerpolicy.VerdictSessionCookieNoSecure,
			headerpolicy.VerdictSessionCookieNoHTTPOnly,
			headerpolicy.VerdictSessionCookieNoneNoSec:
			add("headerpolicy", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), true)
		default:
			// Credentialed external CORS, hardening posture
			// and SameSite shape: real, but ranked below.
			add("headerpolicy", e.Verdict, e.Method+" "+e.Endpoint, e.Detail(), false)
		}
	}
	for _, e := range raceguard.Analyze(exchanges) {
		if e.Verdict == raceguard.VerdictRefusedOnly {
			continue // guard evidence, not triage
		}
		add("raceguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range amplify.Analyze(exchanges) {
		add("amplify", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range pathnorm.Analyze(exchanges) {
		if e.Verdict == pathnorm.VerdictVariantRefused {
			continue // edge normalising correctly
		}
		add("pathnorm", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range csrfguard.Analyze(exchanges) {
		if !e.Loud {
			// Defence observed is good news and
			// unjudgeable (headers not captured) would
			// flood triage on headerless recordings;
			// both stay in the module's own command.
			continue
		}
		add("csrfguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range cachepoison.Analyze(exchanges) {
		add("cachepoison", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range hpp.Analyze(exchanges) {
		if e.Verdict == hpp.VerdictRefusedOnly {
			continue // validation working
		}
		add("hpp", e.Verdict, e.Method+" "+e.Template+" "+e.Param, e.Detail(), e.Loud)
	}
	for _, e := range grpcguard.Analyze(exchanges) {
		add("grpcguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range soapguard.Analyze(exchanges) {
		add("soapguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range ratelimit.Analyze(exchanges) {
		if e.Verdict == ratelimit.VerdictUnjudgeable {
			continue // headerless recordings would flood triage
		}
		add("ratelimit", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range sessionfix.Analyze(exchanges) {
		if !e.Loud {
			continue // rotation/token/clearing good news and
			// unjudgeable stay in the module's own command
		}
		add("sessionfix", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range injectmark.Analyze(exchanges) {
		if e.Verdict == injectmark.VerdictProbeRefused {
			continue // validation working
		}
		add("injectmark", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range methodoverride.Analyze(exchanges) {
		if !e.Loud {
			continue // POST tunnelling / safe / refused shapes
			// stay in the module's own command
		}
		add("methodoverride", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range paramtype.Analyze(exchanges) {
		if !e.Loud {
			continue // single-family structure and refused
			// shapes stay in the module's own command
		}
		add("paramtype", e.Verdict, e.Method+" "+e.Template+" "+e.Param, e.Detail(), e.Loud)
	}
	for _, e := range sri.Analyze(exchanges) {
		if !e.Loud {
			continue // style/passive/integrity-observed shapes
			// stay in the module's own command
		}
		add("sri", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range loginform.Analyze(exchanges) {
		if !e.Loud {
			continue // autocomplete / clean-form inventory
			// stays in the module's own command
		}
		add("loginform", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range frameguard.Analyze(exchanges) {
		if !e.Loud {
			continue // sandboxed / same-origin inventory
			// stays in the module's own command
		}
		add("frameguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range referrerleak.Analyze(exchanges) {
		if !e.Loud {
			continue // sensitive-URL / unsafe-policy inventory
			// stays in the module's own command
		}
		add("referrerleak", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range cookieprefix.Analyze(exchanges) {
		if !e.Loud {
			continue // kept-contract / unjudgeable inventory
			// stays in the module's own command
		}
		add("cookieprefix", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range smuggleguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("smuggleguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range cspguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("cspguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range isolationguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("isolationguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range captchaguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("captchaguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range jsonpguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("jsonpguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range domsink.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("domsink", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range postmessageguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("postmessageguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range jslib.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("jslib", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range dirlisting.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("dirlisting", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range samlguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("samlguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range otpguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("otpguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range csvguard.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("csvguard", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, e := range passwordpolicy.Analyze(exchanges) {
		if !e.Loud {
			continue // quiet inventory stays in the
			// module's own command
		}
		add("passwordpolicy", e.Verdict, e.Method+" "+e.Template, e.Detail(), e.Loud)
	}
	for _, c := range xloc.FindConflicts(exchanges) {
		add("xloc", c.Kind, c.Method+" "+c.URL, c.Detail(), true)
	}
	if spec != nil {
		report := shadow.Analyze(spec, exchanges)
		for _, r := range report.Shadow {
			switch r.Verdict {
			case shadow.VerdictShadowOpen:
				add("shadow", r.Verdict, r.Method+" "+r.Template, r.Detail(), true)
			case shadow.VerdictShadowInconclusive:
				add("shadow", r.Verdict, r.Method+" "+r.Template, r.Detail(), false)
			}
		}
		for _, b := range bulk.Analyze(spec, exchanges) {
			subject := b.Operation.Method + " " + b.Operation.Path
			if b.AuthVerdict == bulk.AuthWeaker {
				add("bulk", b.AuthVerdict, subject, b.Detail(), true)
			} else if b.Visibility == bulk.VisibilityUnverifiable {
				add("bulk", b.Visibility, subject, b.Detail(), false)
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Loud != out[j].Loud {
			return out[i].Loud
		}
		if out[i].Module != out[j].Module {
			return out[i].Module < out[j].Module
		}
		if out[i].Subject != out[j].Subject {
			return out[i].Subject < out[j].Subject
		}
		return out[i].Verdict < out[j].Verdict
	})
	return out
}

// Summary counts loud and total signals for reporting.
func Summary(signals []Signal) string {
	loud := 0
	for _, s := range signals {
		if s.Loud {
			loud++
		}
	}
	return fmt.Sprintf("%d signal(s), %d loud", len(signals), loud)
}
