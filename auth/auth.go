// Package auth handles password hashing (bcrypt) and stateless session cookies
// (HMAC-signed uid + expiry). The signing key comes from CONSOLE_SECRET.
package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type Auth struct{ secret []byte }

func New(secret []byte) *Auth { return &Auth{secret: secret} }

func HashPassword(pw string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(b), err
}

func CheckPassword(hash, pw string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
}

// Sign returns a session cookie "payload.sig" where payload is base64(uid|expUnix)
// and sig is the base64 HMAC-SHA256 of the payload.
func (a *Auth) Sign(uid int64, ttl time.Duration, now time.Time) string {
	payload := fmt.Sprintf("%d|%d", uid, now.Add(ttl).Unix())
	p := base64.RawURLEncoding.EncodeToString([]byte(payload))
	return p + "." + a.mac(p)
}

// Verify checks the cookie's HMAC (constant-time) and expiry; returns the uid.
func (a *Auth) Verify(cookie string, now time.Time) (int64, bool) {
	p, sig, found := strings.Cut(cookie, ".")
	if !found || !hmac.Equal([]byte(sig), []byte(a.mac(p))) {
		return 0, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return 0, false
	}
	uidStr, expStr, ok := strings.Cut(string(raw), "|")
	if !ok {
		return 0, false
	}
	uid, err1 := strconv.ParseInt(uidStr, 10, 64)
	exp, err2 := strconv.ParseInt(expStr, 10, 64)
	if err1 != nil || err2 != nil || now.Unix() >= exp {
		return 0, false
	}
	return uid, true
}

func (a *Auth) mac(payload string) string {
	m := hmac.New(sha256.New, a.secret)
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
