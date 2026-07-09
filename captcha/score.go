package captcha

import (
	"encoding/json"
	"math"
)

// Score maps a raw behavioral trace to a human-likeness score in [0,1].
// -1 means "no score": absent or unparseable trace.
//
// ponytail: hand-rolled bootstrap heuristic until a trained detector-core model exists —
// swap the body for a model call (haptcha-server imports detector-core), keep the
// signature. Pointer-only: key events are accepted in the shape but not scored yet.
//
// Two pointer shapes are accepted, per sample:
//
//	{"dt":16,"dx":3,"dy":-1}   explicit inter-sample delta, milliseconds
//	{"tMs":812.4,"dx":3,...}   absolute timestamp — the @haptcha/client Collector shape;
//	                           deltas are derived from consecutive samples
func Score(trace []byte) float64 {
	if len(trace) == 0 {
		return -1
	}
	var t struct {
		Pointer []struct{ Dt, TMs, Dx, Dy float64 } `json:"pointer"`
		Keys    []json.RawMessage                   `json:"keys"`
	}
	if json.Unmarshal(trace, &t) != nil || (len(t.Pointer) == 0 && len(t.Keys) == 0) {
		return -1
	}

	// Signals over the pointer stream.
	var total float64
	dts := make([]float64, 0, len(t.Pointer))
	speeds := make([]float64, 0, len(t.Pointer))
	prevT := math.NaN()
	for _, p := range t.Pointer {
		dt := p.Dt
		if dt == 0 && p.TMs > 0 { // Collector shape: derive dt from timestamps
			if !math.IsNaN(prevT) {
				dt = p.TMs - prevT
			}
			prev := prevT
			prevT = p.TMs
			if math.IsNaN(prev) {
				continue // first sample has no delta
			}
			if dt == 0 {
				continue // coalesced events can share a timestamp; not suspicious
			}
		}
		if dt <= 0 {
			return 0 // impossible timing: replayed or fabricated
		}
		total += dt
		dts = append(dts, dt)
		speeds = append(speeds, math.Hypot(p.Dx, p.Dy)/dt)
	}

	score := 0.0
	if len(t.Pointer) >= 20 {
		score += 0.15
	}
	if total >= 300 && total <= 120_000 { // 0.3s .. 120s of activity
		score += 0.15
	}
	// Humans jitter; constant-step bots do not. Coefficient of variation > 5%.
	if cv(speeds) > 0.05 {
		score += 0.35
	}
	if cv(dts) > 0.05 {
		score += 0.35
	}
	return math.Round(score*100) / 100 // 2-decimal wire precision, like reCAPTCHA
}

// cv is the coefficient of variation (stddev/mean); 0 for empty or zero-mean input.
func cv(xs []float64) float64 {
	if len(xs) < 2 {
		return 0
	}
	var sum float64
	for _, x := range xs {
		sum += x
	}
	mean := sum / float64(len(xs))
	if mean == 0 {
		return 0
	}
	var ss float64
	for _, x := range xs {
		d := x - mean
		ss += d * d
	}
	return math.Sqrt(ss/float64(len(xs))) / mean
}
