// Package captcha runs the per-site challenge flow: issue a challenge, verify the solved
// PoW gate and mint a single-use token (scored from the optional behavioral trace), then
// redeem that token on siteverify.
package captcha

import (
	"context"
	"errors"
	"log"
	"sync"
	"time"

	"github.com/haptcha-com/haptcha-console/db"
	"github.com/haptcha-com/haptcha-console/pow"
	"github.com/haptcha-com/haptcha-console/sites"
)

var (
	ErrUnknownSite      = errors.New("captcha: unknown site key")
	ErrOriginNotAllowed = errors.New("captcha: origin not in the site's allow-list")
	ErrInvalidNonce     = errors.New("captcha: unknown, expired or reused nonce")
	ErrInvalidSolution  = errors.New("captcha: solution failed the PoW gate")
)

const ttl = 2 * time.Minute

// Service holds the per-process nonce and token stores plus the DB pool for config/stats.
type Service struct {
	pool   *db.Pool
	nonces *store[nonceData]
	tokens *store[tokenData]
	now    func() time.Time

	// OverQuota, when set, is consulted on siteverify before redeeming and recording;
	// true means the site's monthly verification quota is exhausted. Wired by the
	// server when a plan provider is configured; nil = self-host, unlimited.
	OverQuota func(ctx context.Context, site sites.Site) bool
}

type nonceData struct {
	siteID     int64
	difficulty int
	variant    string
	host       string // challenge origin host, becomes the token's hostname
}

type tokenData struct {
	siteID   int64
	score    float64 // -1 = no trace
	issuedAt time.Time
	hostname string
}

type Challenge struct {
	Nonce      string `json:"nonce"`
	Difficulty int    `json:"difficulty"`
	Variant    string `json:"variant"`
	Theme      string `json:"theme"` // auto | light | dark — site-configured widget appearance
	Size       string `json:"size"`  // normal | compact
	Exp        int64  `json:"exp"`   // unix seconds
}

func New(pool *db.Pool) *Service {
	return &Service{pool: pool, nonces: newStore[nonceData](ttl), tokens: newStore[tokenData](ttl), now: time.Now}
}

// StartReaper sweeps expired entries from both stores until ctx is done. Without it the
// stores only shed entries on take(), so abandoned challenges would accumulate.
func (s *Service) StartReaper(ctx context.Context) {
	t := time.NewTicker(ttl / 2)
	go func() {
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				now := s.now()
				s.nonces.reap(now)
				s.tokens.reap(now)
			}
		}
	}()
}

// Challenge issues a nonce + the site's configured variant/difficulty for the given
// public site key (server-authoritative: console edits apply on the very next call).
// sandboxVariant/sandboxDifficulty override the site config when non-zero — the server
// passes them ONLY for the demo site. If the site restricts origins, originHost must be
// on its allow-list.
func (s *Service) Challenge(ctx context.Context, siteKey, originHost, sandboxVariant string, sandboxDifficulty int) (Challenge, error) {
	site, err := sites.GetBySiteKey(ctx, s.pool, siteKey)
	if err != nil {
		return Challenge{}, ErrUnknownSite
	}
	if !site.AllowsOrigin(originHost) {
		return Challenge{}, ErrOriginNotAllowed
	}
	nonce := sites.RandToken(32)
	// Rotate among the site's allowed variants, keyed off the random nonce (a bot can't
	// predict which challenge it gets). Sandbox override (demo site only) wins.
	variant, difficulty := site.PickVariant(nonce[0]), site.Difficulty
	if sandboxVariant != "" && sites.ValidVariant(sandboxVariant) {
		variant = sandboxVariant
	}
	if sandboxDifficulty >= 1 && sandboxDifficulty <= 24 {
		difficulty = sandboxDifficulty
	}
	now := s.now()
	s.nonces.put(nonce, nonceData{siteID: site.ID, difficulty: difficulty, variant: variant, host: originHost}, now)
	return Challenge{Nonce: nonce, Difficulty: difficulty, Variant: variant, Theme: site.Theme, Size: site.Size, Exp: now.Add(ttl).Unix()}, nil
}

// IssueToken consumes the nonce, verifies the PoW, scores the optional behavioral trace,
// and returns a single-use token bound to the site. Failure modes are ErrInvalidNonce
// (unknown/expired/reused nonce or site mismatch) and ErrInvalidSolution.
func (s *Service) IssueToken(ctx context.Context, siteKey, nonce, solution string, trace []byte) (string, error) {
	nd, ok := s.nonces.take(nonce, s.now())
	if !ok {
		return "", ErrInvalidNonce
	}
	site, err := sites.GetBySiteKey(ctx, s.pool, siteKey)
	if err != nil || site.ID != nd.siteID {
		return "", ErrInvalidNonce
	}
	if !pow.Verify(nonce, solution, nd.difficulty) {
		return "", ErrInvalidSolution
	}
	tok := sites.RandToken(32)
	s.tokens.put(tok, tokenData{siteID: site.ID, score: Score(trace), issuedAt: s.now(), hostname: nd.host}, s.now())
	return tok, nil
}

// Verdict is the full siteverify outcome, shaped for the reCAPTCHA-compatible wire
// response. Score -1 means "no trace, no score" (omitted on the wire). ChallengeTS is
// zero when the token was not found.
type Verdict struct {
	Success     bool
	Score       float64
	ChallengeTS time.Time
	Hostname    string
	ErrorCodes  []string
}

// SiteVerify redeems a token for a site identified by its private secret. Single-use;
// records the outcome for stats. Semantics follow reCAPTCHA: unknown/expired/reused
// token → timeout-or-duplicate; score below the site's min_score → Success=false with
// the score present and NO error code.
func (s *Service) SiteVerify(ctx context.Context, secret, token string) Verdict {
	site, err := sites.GetBySecret(ctx, s.pool, secret)
	if err != nil {
		return Verdict{Score: -1, ErrorCodes: []string{"invalid-input-secret"}}
	}
	if s.OverQuota != nil && s.OverQuota(ctx, site) {
		// quota exhausted: do not redeem, do not record
		return Verdict{Score: -1, ErrorCodes: []string{"quota-exceeded"}}
	}
	td, ok := s.tokens.take(token, s.now())
	if !ok || td.siteID != site.ID {
		return Verdict{Score: -1, ErrorCodes: []string{"timeout-or-duplicate"}}
	}
	// A site that gates on score (min_score > 0) must not be bypassable by simply
	// omitting the trace: no score → fail. Sites with min_score 0 stay PoW-only.
	pass := td.score >= site.MinScore || (td.score < 0 && site.MinScore == 0)
	var score *float64 // NULL for PoW-only (no trace) so it never skews score analytics
	if td.score >= 0 {
		v := td.score
		score = &v
	}
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO verifications(site_id, outcome, score, hostname) VALUES($1,$2,$3,$4)`,
		site.ID, pass, score, td.hostname); err != nil {
		log.Printf("captcha: record verification for site %d: %v", site.ID, err)
	}
	return Verdict{Success: pass, Score: td.score, ChallengeTS: td.issuedAt, Hostname: td.hostname}
}

// store is a single-use, expiring keyed store.
type store[V any] struct {
	mu  sync.Mutex
	m   map[string]entry[V]
	ttl time.Duration
}
type entry[V any] struct {
	val     V
	expires time.Time
}

func newStore[V any](ttl time.Duration) *store[V] {
	return &store[V]{m: make(map[string]entry[V]), ttl: ttl}
}
func (s *store[V]) put(k string, v V, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = entry[V]{val: v, expires: now.Add(s.ttl)}
}
func (s *store[V]) take(k string, now time.Time) (V, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.m[k]
	var zero V
	if !ok {
		return zero, false
	}
	delete(s.m, k)
	if now.After(e.expires) {
		return zero, false
	}
	return e.val, true
}
func (s *store[V]) reap(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, e := range s.m {
		if now.After(e.expires) {
			delete(s.m, k)
		}
	}
}
func (s *store[V]) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.m)
}
