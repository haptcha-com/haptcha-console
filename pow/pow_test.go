package pow

import (
	"crypto/sha256"
	"strconv"
	"testing"
)

func TestVerify(t *testing.T) {
	if !Verify("n", "s", 0) {
		t.Fatal("difficulty 0 must accept any solution")
	}
	const nonce = "challenge"
	const bits = 8
	var sol string
	for i := 0; ; i++ {
		sol = strconv.Itoa(i)
		h := sha256.Sum256([]byte(nonce + sol))
		if leadingZeroBits(h[:]) >= bits {
			break
		}
	}
	if !Verify(nonce, sol, bits) {
		t.Fatalf("valid solution rejected")
	}
	h := sha256.Sum256([]byte(nonce + sol))
	got := leadingZeroBits(h[:])
	if Verify(nonce, sol, got+1) {
		t.Fatalf("solution with %d zero bits accepted at difficulty %d", got, got+1)
	}
}
