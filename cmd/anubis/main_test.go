package main

import "testing"

func TestHalfWorkers(t *testing.T) {
	for _, tc := range []struct{ available, want int }{{1, 1}, {2, 1}, {3, 1}, {4, 2}, {7, 3}, {8, 4}} {
		if got := halfWorkers(tc.available); got != tc.want {
			t.Fatalf("halfWorkers(%d)=%d, want %d", tc.available, got, tc.want)
		}
	}
}
