package captcha

import (
	"fmt"
	"strings"
	"testing"
)

func pointerTrace(samples []string) []byte {
	return []byte(`{"pointer":[` + strings.Join(samples, ",") + `],"t0":1700000000000}`)
}

func TestScoreHumanish(t *testing.T) {
	// jittered timing and curved movement, ~1.2s
	var ss []string
	for i := 0; i < 40; i++ {
		dt := 14 + (i*7)%23 // 14..36ms, irregular
		dx := 1 + (i*3)%9
		dy := (i * 5) % 7
		ss = append(ss, fmt.Sprintf(`{"dt":%d,"dx":%d,"dy":%d}`, dt, dx, dy))
	}
	got := Score(pointerTrace(ss))
	if got < 0.7 {
		t.Fatalf("human-ish trace scored %v, want >= 0.7", got)
	}
}

func TestScoreConstantVelocityBot(t *testing.T) {
	var ss []string
	for i := 0; i < 50; i++ {
		ss = append(ss, `{"dt":16,"dx":2,"dy":0}`)
	}
	got := Score(pointerTrace(ss))
	if got >= 0.5 {
		t.Fatalf("constant-velocity bot scored %v, want < 0.5", got)
	}
}

func TestScoreImpossibleTiming(t *testing.T) {
	if got := Score(pointerTrace([]string{`{"dt":16,"dx":1,"dy":1}`, `{"dt":0,"dx":1,"dy":1}`})); got != 0 {
		t.Fatalf("dt<=0 trace scored %v, want 0", got)
	}
}

func TestScoreAbsentOrGarbage(t *testing.T) {
	for _, tr := range [][]byte{nil, {}, []byte("not json"), []byte(`{"pointer":[],"keys":[]}`)} {
		if got := Score(tr); got != -1 {
			t.Fatalf("Score(%q) = %v, want -1", tr, got)
		}
	}
}

// TestScoreCollectorShape feeds the exact shape the @haptcha/client Collector emits:
// absolute tMs timestamps, no dt. A jittery human stream must score high — this is the
// regression test for the shape mismatch that scored every real widget user 0.
func TestScoreCollectorShape(t *testing.T) {
	var ss []string
	tm := 100.0
	for i := 0; i < 60; i++ {
		tm += 12 + float64(i%7)*3.5 // human-ish jitter
		ss = append(ss, fmt.Sprintf(`{"tMs":%.1f,"dx":%d,"dy":%d}`, tm, i%5-2, i%3-1))
	}
	if got := Score(pointerTrace(ss)); got < 0.7 {
		t.Fatalf("collector-shape human trace must score >= 0.7, got %v", got)
	}

	// same shape, machine-constant cadence → low
	ss = ss[:0]
	tm = 100.0
	for i := 0; i < 60; i++ {
		tm += 16
		ss = append(ss, fmt.Sprintf(`{"tMs":%.1f,"dx":5,"dy":0}`, tm))
	}
	if got := Score(pointerTrace(ss)); got >= 0.5 {
		t.Fatalf("collector-shape constant trace must score < 0.5, got %v", got)
	}

	// a duplicate timestamp (coalesced events) inside a human stream must not tank it
	ss = ss[:0]
	tm = 100.0
	for i := 0; i < 60; i++ {
		if i != 30 { // sample 30 repeats sample 29's timestamp
			tm += 12 + float64(i%7)*3.5
		}
		ss = append(ss, fmt.Sprintf(`{"tMs":%.1f,"dx":%d,"dy":%d}`, tm, i%5-2, i%3-1))
	}
	if got := Score(pointerTrace(ss)); got < 0.7 {
		t.Fatalf("a timestamp tie must not tank a human trace, got %v", got)
	}
}
