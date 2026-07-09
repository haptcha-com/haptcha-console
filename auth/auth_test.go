package auth

import (
	"testing"
	"time"
)

func TestPasswordHashing(t *testing.T) {
	h, err := HashPassword("s3cret-pw")
	if err != nil {
		t.Fatal(err)
	}
	if h == "s3cret-pw" {
		t.Fatal("hash must not equal the password")
	}
	if !CheckPassword(h, "s3cret-pw") {
		t.Fatal("correct password should verify")
	}
	if CheckPassword(h, "wrong") {
		t.Fatal("wrong password must not verify")
	}
}

func TestSessionCookie(t *testing.T) {
	a := New([]byte("test-secret-key"))
	now := time.Unix(1_700_000_000, 0)
	c := a.Sign(42, time.Hour, now)

	uid, ok := a.Verify(c, now)
	if !ok || uid != 42 {
		t.Fatalf("valid cookie: uid=%d ok=%v", uid, ok)
	}
	// Expired.
	if _, ok := a.Verify(c, now.Add(2*time.Hour)); ok {
		t.Fatal("expired cookie must be rejected")
	}
	// Tampered signature.
	if _, ok := a.Verify(c+"x", now); ok {
		t.Fatal("tampered signature must be rejected")
	}
	// Different key can't verify.
	other := New([]byte("other-secret"))
	if _, ok := other.Verify(c, now); ok {
		t.Fatal("cookie must not verify under a different key")
	}
}
