// Package pow is the SHA-256 leading-zero-bits proof-of-work gate. Public by design
// (Kerckhoffs) — the client searches for a solution whose SHA-256(nonce+solution) digest
// has at least `bits` leading zero bits.
package pow

import (
	"crypto/sha256"
	"math/bits"
)

// Verify reports whether solution satisfies the challenge at the given difficulty.
// bits <= 0 accepts any solution (gate disabled).
func Verify(nonce, solution string, difficulty int) bool {
	if difficulty <= 0 {
		return true
	}
	h := sha256.Sum256([]byte(nonce + solution))
	return leadingZeroBits(h[:]) >= difficulty
}

func leadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		n += bits.LeadingZeros8(x)
		break
	}
	return n
}
