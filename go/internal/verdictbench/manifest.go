package verdictbench

import (
	"github.com/juraijmughal378-png/b0la-hunt3r/go/internal/benchmanifest"
)

// ManifestSkeleton exports the offline corpus as a
// benchmanifest skeleton: same case IDs and sealed
// ground-truth labels, so Week 6 scoring vocabulary
// is identical offline and live. Lab/method/endpoint
// are corpus placeholders — a live manifest replaces
// them with the frozen lab cases before sealing; this
// skeleton must never be presented as the live
// benchmark manifest.
func ManifestSkeleton() benchmanifest.Manifest {
	cases := Corpus()
	out := benchmanifest.Manifest{
		Version:      "corpus-skeleton-1",
		Protocol:     "docs/autorize-benchmark-protocol.md",
		ProtocolHash: "0000000000000000000000000000000000000000000000000000000000000000", // placeholder, replace at seal
		SealedAt:     "1970-01-01T00:00:00Z",                                             // placeholder, replace at seal
	}
	for _, c := range cases {
		v := c.Vulnerable
		out.Cases = append(out.Cases, benchmanifest.Case{
			ID:               c.ID,
			Lab:              "offline-corpus",
			Method:           "GET",
			EndpointTemplate: "/lab/" + c.ID,
			ObjectRef:        c.Shape,
			Owner:            "alice",
			Attacker:         "bob",
			AccessType:       "read",
			Vulnerable:       &v,
			Note:             "offline corpus shape; replace with frozen lab case before sealing",
		})
	}
	return out
}
