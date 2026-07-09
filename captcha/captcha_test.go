package captcha

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/bits"
	"os"
	"strconv"
	"testing"

	"github.com/haptcha-com/haptcha-console/db"
	"github.com/haptcha-com/haptcha-console/sites"
)

func setup(t *testing.T) (*Service, sites.Site) {
	t.Helper()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	db.Migrate(ctx, pool)
	var uid int64
	pool.QueryRow(ctx, `INSERT INTO users(email,password_hash) VALUES($1,'x') RETURNING id`,
		"cap-"+sites.RandToken(6)+"@t.local").Scan(&uid)
	t.Cleanup(func() { pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, uid); pool.Close() })
	site, err := sites.Create(ctx, pool, uid, "s", []string{"pow"}, 8, nil)
	if err != nil {
		t.Fatal(err)
	}
	return New(pool), site
}

func solve(nonce string, difficulty int) string {
	for i := 0; ; i++ {
		s := strconv.Itoa(i)
		h := sha256.Sum256([]byte(nonce + s))
		n := 0
		for _, b := range h {
			if b == 0 {
				n += 8
				continue
			}
			n += bits.LeadingZeros8(b)
			break
		}
		if n >= difficulty {
			return s
		}
	}
}

func TestFullFlow(t *testing.T) {
	svc, site := setup(t)
	ctx := context.Background()

	ch, err := svc.Challenge(ctx, site.SiteKey, "", "", 0)
	if err != nil || ch.Difficulty != 8 || ch.Variant != "pow" || ch.Exp == 0 {
		t.Fatalf("challenge: %v %+v", err, ch)
	}
	sol := solve(ch.Nonce, ch.Difficulty)
	tok, err := svc.IssueToken(ctx, site.SiteKey, ch.Nonce, sol, nil)
	if err != nil || tok == "" {
		t.Fatalf("issue token: %v %q", err, tok)
	}
	v := svc.SiteVerify(ctx, site.Secret, tok)
	if !v.Success {
		t.Fatalf("siteverify with valid secret+token should pass: %+v", v)
	}
	if v.Score != -1 {
		t.Fatalf("no trace must mean score -1, got %v", v.Score)
	}
	if v.ChallengeTS.IsZero() {
		t.Fatal("verdict must carry the challenge timestamp")
	}
	// single-use
	again := svc.SiteVerify(ctx, site.Secret, tok)
	if again.Success || len(again.ErrorCodes) != 1 || again.ErrorCodes[0] != "timeout-or-duplicate" {
		t.Fatalf("reused token must fail with timeout-or-duplicate: %+v", again)
	}
}

func TestWrongSecretAndBadSolution(t *testing.T) {
	svc, site := setup(t)
	ctx := context.Background()
	ch, _ := svc.Challenge(ctx, site.SiteKey, "", "", 0)

	// bad solution -> ErrInvalidSolution
	if _, err := svc.IssueToken(ctx, site.SiteKey, ch.Nonce, "definitely-wrong", nil); !errors.Is(err, ErrInvalidSolution) {
		t.Fatalf("bad solution: %v", err)
	}
	// nonce was consumed -> ErrInvalidNonce
	if _, err := svc.IssueToken(ctx, site.SiteKey, ch.Nonce, "0", nil); !errors.Is(err, ErrInvalidNonce) {
		t.Fatalf("reused nonce: %v", err)
	}
	// unknown site key
	if _, err := svc.Challenge(ctx, "nope", "", "", 0); err != ErrUnknownSite {
		t.Fatalf("unknown site key: %v", err)
	}
	// valid token but wrong secret
	ch2, _ := svc.Challenge(ctx, site.SiteKey, "", "", 0)
	tok, _ := svc.IssueToken(ctx, site.SiteKey, ch2.Nonce, solve(ch2.Nonce, ch2.Difficulty), nil)
	v := svc.SiteVerify(ctx, "wrong-secret", tok)
	if v.Success || len(v.ErrorCodes) != 1 || v.ErrorCodes[0] != "invalid-input-secret" {
		t.Fatalf("wrong secret must fail with invalid-input-secret: %+v", v)
	}
}

func TestTraceScoreGatesVerdict(t *testing.T) {
	svc, site := setup(t)
	ctx := context.Background()

	// raise the bar so a bot-ish trace fails
	if _, err := sites.Update(ctx, svc.pool, site.UserID, site.ID, sites.SiteUpdate{
		Name: site.Name, Variants: []string{"pow"}, Difficulty: 8, MinScore: 0.5,
	}); err != nil {
		t.Fatal(err)
	}
	ch, _ := svc.Challenge(ctx, site.SiteKey, "", "", 0)
	botTrace := []byte(`{"pointer":[` + repeatSamples(50) + `]}`)
	tok, err := svc.IssueToken(ctx, site.SiteKey, ch.Nonce, solve(ch.Nonce, ch.Difficulty), botTrace)
	if err != nil {
		t.Fatal(err)
	}
	v := svc.SiteVerify(ctx, site.Secret, tok)
	if v.Success {
		t.Fatalf("bot-ish trace under min_score must fail: %+v", v)
	}
	if v.Score < 0 || len(v.ErrorCodes) != 0 {
		t.Fatalf("low score failure must carry the score and NO error codes: %+v", v)
	}

	// Omitting the trace entirely must not bypass a score-gated site.
	ch2, _ := svc.Challenge(ctx, site.SiteKey, "", "", 0)
	tok2, err := svc.IssueToken(ctx, site.SiteKey, ch2.Nonce, solve(ch2.Nonce, ch2.Difficulty), nil)
	if err != nil {
		t.Fatal(err)
	}
	if v2 := svc.SiteVerify(ctx, site.Secret, tok2); v2.Success {
		t.Fatalf("traceless token must fail when min_score > 0: %+v", v2)
	}
}

func repeatSamples(n int) string {
	out := ""
	for i := 0; i < n; i++ {
		if i > 0 {
			out += ","
		}
		out += `{"dt":16,"dx":2,"dy":0}`
	}
	return out
}
