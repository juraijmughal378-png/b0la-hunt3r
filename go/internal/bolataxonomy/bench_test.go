package bolataxonomy

import (
	"fmt"
	"testing"
)

// benchDescriptors builds n realistic confirmed-finding
// descriptors spread across every family shape, the way a
// large engagement's finding list would arrive.
func benchDescriptors(n int) []Descriptor {
	shapes := []Descriptor{
		{Method: "GET", Path: "/api/documents/{id}", IdentifierLocation: LocationPath, ActionKind: ActionRead, PrivilegeDirection: DirectionHorizontal},
		{Method: "PUT", Path: "/api/documents/{id}", IdentifierLocation: LocationPath, ActionKind: ActionWrite, PrivilegeDirection: DirectionHorizontal},
		{Method: "DELETE", Path: "/api/orders/{id}", IdentifierLocation: LocationQuery, ActionKind: ActionDelete, PrivilegeDirection: DirectionHorizontal},
		{Method: "POST", Path: "/api/invoices/{id}/approve", IdentifierLocation: LocationBody, ActionKind: ActionCustomAction, PrivilegeDirection: DirectionHorizontal},
		{Method: "POST", Path: "node", IdentifierLocation: LocationGraphQLGlobalID, ActionKind: ActionRead, PrivilegeDirection: DirectionHorizontal},
		{Method: "POST", Path: "Mutation.deleteDocument", IdentifierLocation: LocationGraphQLGlobalID, ActionKind: ActionDelete, PrivilegeDirection: DirectionHorizontal},
		{Method: "GET", Path: "/api/projects/{id}/files/{fileId}", IdentifierLocation: LocationNested, ActionKind: ActionRead, PrivilegeDirection: DirectionHorizontal},
		{Method: "POST", Path: "/api/documents/batch", IdentifierLocation: LocationBatch, ActionKind: ActionWrite, PrivilegeDirection: DirectionHorizontal},
		{Method: "GET", Path: "/api/admin/users", IdentifierLocation: "", ActionKind: ActionRead, PrivilegeDirection: DirectionVertical},
		{Method: "GET", Path: "/api/documents/{id}", IdentifierLocation: LocationPath, ActionKind: ActionRead, PrivilegeDirection: DirectionUnauthenticated},
		{Method: "GET", Path: "/api/shared/{id}", IdentifierLocation: LocationHeader, ActionKind: ActionRead, PrivilegeDirection: DirectionHorizontal, SharedByDesign: true},
		{Method: "GET", Path: "/api/reports/{id}", IdentifierLocation: LocationGraphQLArg, ActionKind: "", PrivilegeDirection: DirectionHorizontal},
	}
	out := make([]Descriptor, n)
	for i := range out {
		d := shapes[i%len(shapes)]
		d.Path = fmt.Sprintf("%s#%d", d.Path, i)
		out[i] = d
	}
	return out
}

var benchClassificationSink Classification
var benchSummarySink Summary

func BenchmarkClassifySingle(b *testing.B) {
	d := Descriptor{Method: "PUT", Path: "/api/documents/{id}", IdentifierLocation: LocationPath, ActionKind: ActionWrite, PrivilegeDirection: DirectionHorizontal}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchClassificationSink = Classify(d)
	}
}

func BenchmarkClassifyAll100(b *testing.B) {
	ds := benchDescriptors(100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := ClassifyAll(ds)
		benchClassificationSink = out[len(out)-1]
	}
}

func BenchmarkSummarize100(b *testing.B) {
	ds := benchDescriptors(100)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSummarySink = Summarize(ds)
	}
}

func BenchmarkSummarizeClassifications100(b *testing.B) {
	cs := ClassifyAll(benchDescriptors(100))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchSummarySink = SummarizeClassifications(cs)
	}
}
