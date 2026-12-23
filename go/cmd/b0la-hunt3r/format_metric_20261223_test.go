package main

import (
	"math"
	"testing"
)

func TestFormatMetricEndpointGuard20261223(t *testing.T) {
	cases := []struct {
		in   *float64
		want string
	}{
		{nil, "n/a"},
		{ptr(0), "0.000"},
		{ptr(1), "1.000"},
		{ptr(0.9996), "<1.000"},
		{ptr(0.0004), ">0.000"},
		{ptr(0.5), "0.500"},
		{ptr(math.NaN()), "n/a"},
		{ptr(math.Inf(1)), "n/a"},
	}
	for _, c := range cases {
		if got := formatMetric(c.in); got != c.want {
			t.Errorf("formatMetric(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}

func ptr(v float64) *float64 { return &v }
