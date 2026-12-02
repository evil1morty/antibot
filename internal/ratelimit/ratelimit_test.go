package ratelimit

import (
	"strconv"
	"testing"
	"time"
)

func TestLimiterBoundedAndLimits(t *testing.T) {
	l := New(0.01, 3) // refill takes 100 s: no refill during the test
	for i := 0; i < 3; i++ {
		if !l.Allow("a") {
			t.Fatal("burst should pass")
		}
	}
	if l.Allow("a") {
		t.Fatal("4th request within a second should be limited")
	}
	start := time.Now()
	for i := 0; i < maxKeys+100000; i++ {
		l.Allow(strconv.Itoa(i))
	}
	if d := time.Since(start); d > 15*time.Second { // the quadratic bug took hours at this size; -race is ~10x slower
		t.Fatalf("full map makes Allow slow (inline sweep per request?): %v", d)
	}
	if n := len(l.m); n > maxKeys {
		t.Fatalf("map grew past cap: %d", n)
	}
	if l.Allow("a") {
		t.Fatal("tracked key must stay limited when the map is full")
	}
}
