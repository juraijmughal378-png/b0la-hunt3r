// Package mlrank is the ML ranking layer (Ultra Pro Max
// upgrade, 2026-12-17). HARD RULE: the model only ranks
// which candidate endpoints to test first. It never
// confirms a finding — CONFIRMED verdicts remain the
// deterministic oracle's alone. Rank is order only:
// everything is still tested.
//
// Features are structural only: method class, ID type,
// status triple, length ratio, JSON key-set overlap,
// private-field presence flags. No tokens, cookies,
// emails, canary values, URLs or response values ever
// enter a feature row, so datasets are safe to publish
// (e.g. Kaggle) and train on free GPU/TPU quota.
package mlrank

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// Label is the ground-truth class of a candidate, from
// oracle verdicts / truth files / synthetic generation.
type Label string

const (
	LabelConfirmed Label = "confirmed" // oracle proved cross-identity access
	LabelDefended  Label = "defended"  // other identity correctly refused
	LabelPublic    Label = "public"    // intentionally public data
	LabelShared    Label = "shared"    // intentionally shared (forum/feed)
	// LabelUnlabelled marks an extracted candidate no
	// oracle/truth has judged yet. It is NOT a negative:
	// CSV renders its label_binary empty, and ranking
	// metrics over unlabelled rows are undefined (NaN),
	// so an unjudged candidate can never be silently
	// trained or scored as "defended".
	LabelUnlabelled Label = "unlabelled"
)

// Binary maps a label to the ranking target: 1 only for
// oracle-confirmed. Public/shared are negatives — ranking
// them high wastes tester time exactly like defended.
func (l Label) Binary() int {
	if l == LabelConfirmed {
		return 1
	}
	return 0
}

func (l Label) Valid() bool {
	switch l {
	case LabelConfirmed, LabelDefended, LabelPublic, LabelShared,
		LabelUnlabelled:
		return true
	}
	return false
}

// GroundTruth reports whether the label is an actual
// judged class (oracle/truth/synthetic generation), as
// opposed to an unlabelled extracted candidate.
func (l Label) GroundTruth() bool {
	switch l {
	case LabelConfirmed, LabelDefended, LabelPublic, LabelShared:
		return true
	}
	return false
}

// IDType classifies the object identifier in the path.
type IDType int

const (
	IDNone IDType = iota
	IDInt
	IDUUID
	IDGlobalID // Relay-style base64 global ID (taxonomy: systematic abuse)
	IDSlug
	IDHash
)

// maxPathDepth is the schema cap for path_depth;
// Extract saturates at it instead of emitting a row
// Validate would reject.
const maxPathDepth = 10000

// FeatureNames is the frozen schema order. Training
// (Kaggle notebook) and Go inference must agree exactly;
// append-only changes, never reorder.
var FeatureNames = []string{
	"method_write",     // PUT/PATCH/POST state-changing
	"method_delete",    // DELETE
	"id_type",          // IDType ordinal
	"path_depth",       // path segments
	"path_user_token",  // users/account/profile/me segment
	"path_admin_token", // admin/manage segment
	"path_collection",  // collection (no object ID) endpoint
	"graphql",          // GraphQL endpoint
	"status_owner_2xx",
	"status_other_2xx",
	"status_anon_2xx",
	"status_other_401_403",
	"status_other_404",
	"length_ratio_other", // len(other body)/len(owner body), capped
	"length_ratio_anon",
	"key_overlap_other", // Jaccard of JSON key sets owner vs other
	"key_overlap_anon",
	"private_keys_owner", // count of private-looking keys, owner view
	"private_keys_other", // count in other-identity view
	"private_keys_anon",
	"owner_key_count",
	"signal_count", // heuristic signals fired pre-oracle
}

// Row is one labelled candidate. Source is provenance
// ("synthetic", "lab-holdout", "export") — never a URL.
type Row struct {
	Features []float64 `json:"features"`
	Label    Label     `json:"label"`
	Source   string    `json:"source"`
}

// Validate checks schema conformance: finite features
// inside their schema ranges (a NaN or an impossible
// value would poison training), a known label, and a
// provenance token that cannot break out of its CSV
// column (a source carrying a comma/newline could forge
// extra dataset rows, e.g. a fake confirmed synthetic).
func (r Row) Validate() error {
	if len(r.Features) != len(FeatureNames) {
		return fmt.Errorf("mlrank: %d features, schema has %d",
			len(r.Features), len(FeatureNames))
	}
	for i, v := range r.Features {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return fmt.Errorf("mlrank: feature %s not finite", FeatureNames[i])
		}
		if err := checkFeatureRange(FeatureNames[i], v); err != nil {
			return err
		}
	}
	if !r.Label.Valid() {
		return fmt.Errorf("mlrank: invalid label") // never echo: may be a planted secret
	}
	if !validSource(r.Source) {
		return fmt.Errorf("mlrank: invalid source provenance")
	}
	return nil
}

// validSource: provenance is one bare token
// ("synthetic", "synthetic-v2", "lab-holdout", "export").
// Anything with CSV/log metacharacters is rejected
// rather than escaped, so provenance stays exact.
func validSource(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	// A provenance token shaped like a credential is a
	// planted secret, not provenance. Same shapes as
	// path segments (2026-12-30q): this list was a
	// subset, so xoxb-/token-/secret-/sk- provenance
	// validated and leaked into CSV/Summarise.
	if secretSegment(s) {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func checkFeatureRange(name string, v float64) error {
	bad := func() error {
		return fmt.Errorf("mlrank: feature %s out of schema range", name)
	}
	integral := v == math.Trunc(v)
	switch name {
	case "method_write", "method_delete", "path_user_token",
		"path_admin_token", "path_collection", "graphql",
		"status_owner_2xx", "status_other_2xx", "status_anon_2xx",
		"status_other_401_403", "status_other_404":
		if v != 0 && v != 1 {
			return bad()
		}
	case "id_type":
		if !integral || v < 0 || v > float64(IDHash) {
			return bad()
		}
	case "path_depth":
		if !integral || v < 0 || v > maxPathDepth {
			return bad()
		}
	case "length_ratio_other", "length_ratio_anon":
		if v < 0 || v > 2 {
			return bad()
		}
	case "key_overlap_other", "key_overlap_anon":
		if v < 0 || v > 1 {
			return bad()
		}
	case "private_keys_owner", "private_keys_other",
		"private_keys_anon", "owner_key_count", "signal_count":
		if !integral || v < 0 || v > 100000 {
			return bad()
		}
	}
	return nil
}

// CSVHeader is the dataset header line.
func CSVHeader() string {
	return strings.Join(append(append([]string{}, FeatureNames...),
		"label", "label_binary", "source"), ",")
}

// CSV renders one row. Values are numbers/labels only.
func (r Row) CSV() string {
	// Exactly schema width (lane N 2026-12-31): a
	// hand-built row with fewer/more features printed
	// that many columns, shifting label/source into
	// feature columns under the header; and a finite
	// but out-of-schema value (method_write=999,
	// length_ratio=1e308) printed verbatim beside the
	// non-finite marker rule. Missing, non-finite and
	// out-of-range features all fail loudly as
	// {invalid-feature}; extra features never print.
	parts := make([]string, 0, len(FeatureNames)+3)
	for i, name := range FeatureNames {
		if i >= len(r.Features) {
			parts = append(parts, "{invalid-feature}")
			continue
		}
		v := r.Features[i]
		if math.IsNaN(v) || math.IsInf(v, 0) ||
			checkFeatureRange(name, v) != nil {
			parts = append(parts, "{invalid-feature}")
			continue
		}
		parts = append(parts, fmt.Sprintf("%.6g", v))
	}
	// Hand-built rows: an invalid/disguised label or
	// source must not forge CSV columns/rows, leak a
	// planted secret, or render binary 0 for an unjudged
	// candidate (that trains it as a negative).
	label, binary, source := "{invalid-label}", "", "{invalid-source}"
	if r.Label.Valid() {
		label = string(r.Label)
		binary = fmt.Sprint(r.Label.Binary())
		if r.Label == LabelUnlabelled {
			binary = "" // unjudged is not a negative
		}
	}
	if validSource(r.Source) {
		source = r.Source
	}
	parts = append(parts, label, binary, source)
	return strings.Join(parts, ",")
}

// Stats summarises a dataset for the dataset card.
type Stats struct {
	Rows    int
	ByLabel map[Label]int
	// BySource keeps provenance next to the counts, so
	// synthetic rows can never be quoted as real ones.
	BySource  map[string]int
	Positives int
}

func Summarise(rows []Row) Stats {
	s := Stats{Rows: len(rows), ByLabel: map[Label]int{},
		BySource: map[string]int{}}
	for _, r := range rows {
		label, source := r.Label, r.Source
		if !label.Valid() {
			label = "{invalid-label}"
		}
		if !validSource(source) {
			source = "{invalid-source}"
		}
		s.ByLabel[label]++
		s.BySource[source]++
		// Only a row that could ship counts as a
		// positive (lane N 2026-12-31 wave2): an
		// invalid confirmed row (no features, secret
		// provenance) inflated the dataset card.
		if r.Validate() == nil {
			s.Positives += r.Label.Binary()
		}
	}
	return s
}

// SortedLabels returns labels present, stable order.
func (s Stats) SortedLabels() []Label {
	out := make([]Label, 0, len(s.ByLabel))
	for l := range s.ByLabel {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func boolF(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func clamp(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
