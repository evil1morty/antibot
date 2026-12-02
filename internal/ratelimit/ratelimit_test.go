package ratelimit

import (
	"fmt"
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
	if d := time.Since(start); d > 2*time.Minute { // a sweep per request would take hours; -race and a busy CI box are much slower
		t.Fatalf("full map makes Allow slow (inline sweep per request?): %v", d)
	}
	if n := len(l.m); n > maxKeys {
		t.Fatalf("map grew past cap: %d", n)
	}
	if l.Allow("a") {
		t.Fatal("tracked key must stay limited when the map is full")
	}
}

func TestBucketsDistinct(t *testing.T) {
	var b Buckets
	for i := 0; i < 50; i++ {
		if b.Add("k", "/same", 3, time.Hour) {
			t.Fatal("repeats of one value must not overflow")
		}
	}
	for i, want := range []bool{false, false, false, true} {
		if got := b.Add("j", fmt.Sprint("/p", i), 3, time.Hour); got != want {
			t.Fatalf("add %d: %v", i, got)
		}
	}
	b.Add("r", "/a", 2, time.Hour)
	b.Add("r", "/b", 2, time.Hour)
	b.Reset("r")
	if b.Add("r", "/c", 2, time.Hour) {
		t.Fatal("reset bucket overflowed")
	}
	for i := 0; i < 6; i++ {
		if b.Add("slow", fmt.Sprint("/s", i), 2, time.Millisecond) {
			t.Fatal("drained bucket overflowed")
		}
		time.Sleep(3 * time.Millisecond)
	}
}
