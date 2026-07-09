// Package sites manages a user's CAPTCHA sites: creation with generated public site_key
// and private secret, owner-scoped listing/lookup, and config updates (variant,
// difficulty, min score, allowed domains).
package sites

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/haptcha-com/haptcha-console/db"
)

// Variants is the allowed set of challenge variants a site can be configured with.
var Variants = []string{"pow", "slider", "mouse", "reaction", "track", "sequence", "grid"}

// ErrBadVariant is returned when a variant outside the allowed set is requested.
var ErrBadVariant = errors.New("sites: unknown challenge variant")

// ErrNotFound is returned by owner-scoped mutations that matched no row.
var ErrNotFound = errors.New("sites: site not found")

// ValidVariant reports whether v is in the allowed variant set.
func ValidVariant(v string) bool {
	for _, x := range Variants {
		if v == x {
			return true
		}
	}
	return false
}

type Site struct {
	ID             int64
	UserID         int64
	Name           string
	SiteKey        string
	Secret         string
	Version        string
	Variant        string   // primary/fallback variant (always in Variants when the set is non-empty)
	Variants       []string // allowed set; when it has >1, the server rotates per challenge
	Difficulty     int
	MinScore       float64
	AllowedDomains []string
	Theme          string // auto | light | dark
	Size           string // normal | compact
}

// PickVariant chooses one variant for a challenge. With a single allowed variant it is
// fixed; with several the server rotates deterministically off the (random) nonce byte,
// so a bot cannot assume which challenge it will get. seed is any byte from the nonce.
func (s Site) PickVariant(seed byte) string {
	switch len(s.Variants) {
	case 0:
		return s.Variant // pre-migration/legacy row
	case 1:
		return s.Variants[0]
	default:
		return s.Variants[int(seed)%len(s.Variants)]
	}
}

// ParseVariants filters a raw list (e.g. checkbox values) down to the valid set, in the
// canonical Variants order, de-duplicated. Empty in → ["pow"].
func ParseVariants(raw []string) []string {
	seen := map[string]bool{}
	for _, v := range raw {
		if ValidVariant(v) {
			seen[v] = true
		}
	}
	out := make([]string, 0, len(seen))
	for _, v := range Variants { // canonical order, no dupes
		if seen[v] {
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		out = []string{"pow"}
	}
	return out
}

// Themes and Sizes are the allowed widget-appearance values (Turnstile-style config).
var Themes = []string{"auto", "light", "dark"}
var Sizes = []string{"normal", "compact"}

func normTheme(t string) string {
	for _, x := range Themes {
		if t == x {
			return t
		}
	}
	return "auto"
}
func normSize(s string) string {
	for _, x := range Sizes {
		if s == x {
			return s
		}
	}
	return "normal"
}

// AllowsOrigin reports whether a browser Origin/Referer host is allowed to use this site.
// An empty allow-list means any origin (open). Matching is on the host, with a leading
// "*." wildcard permitting subdomains.
func (s Site) AllowsOrigin(host string) bool {
	if len(s.AllowedDomains) == 0 {
		return true
	}
	host = strings.ToLower(host)
	for _, d := range s.AllowedDomains {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" {
			continue
		}
		if strings.HasPrefix(d, "*.") {
			if host == d[2:] || strings.HasSuffix(host, d[1:]) {
				return true
			}
		} else if host == d {
			return true
		}
	}
	return false
}

const cols = `id,user_id,name,site_key,secret,version,variant,difficulty,min_score,allowed_domains,theme,size,variants`

func clampDifficulty(d int) int {
	if d == 0 {
		return 12 // unset -> default
	}
	if d < 1 {
		return 1
	}
	if d > 24 {
		return 24
	}
	return d
}

func clampMinScore(m float64) float64 {
	if !(m >= 0) { // also catches NaN
		return 0
	}
	if m > 1 {
		return 1
	}
	return m
}

// Create makes a new site for the user. variant must be in Variants (empty = "pow").
// domains is the allow-list of host names (empty = any origin). The stored version is
// always "v1".
// ponytail: the version column stays in the schema, always 'v1'; variant is the
// user-facing knob now. Drop the column in a later migration if v2 never ships as a version.
func Create(ctx context.Context, pool *db.Pool, userID int64, name string, variants []string, difficulty int, domains []string) (Site, error) {
	variants = ParseVariants(variants) // always non-empty, valid, canonical order
	if domains == nil {
		domains = []string{}
	}
	s := Site{
		UserID: userID, Name: name, Version: "v1", Variant: variants[0], Variants: variants,
		Difficulty: clampDifficulty(difficulty),
		SiteKey:    RandToken(16), Secret: RandToken(24), AllowedDomains: domains,
		Theme: "auto", Size: "normal",
	}
	err := pool.QueryRow(ctx,
		`INSERT INTO sites(user_id, name, site_key, secret, version, variant, variants, difficulty, allowed_domains, theme, size)
		 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`,
		s.UserID, s.Name, s.SiteKey, s.Secret, s.Version, s.Variant, s.Variants, s.Difficulty, s.AllowedDomains, s.Theme, s.Size,
	).Scan(&s.ID)
	if err != nil {
		return Site{}, err
	}
	return s, nil
}

// SiteUpdate is the editable config of a site. Variants is the allowed challenge set;
// empty falls back to ["pow"].
type SiteUpdate struct {
	Name       string
	Variants   []string
	Difficulty int
	MinScore   float64
	Domains    []string
	Theme      string
	Size       string
}

// Update rewrites a site's config, owner-scoped. Difficulty is clamped to [1,24],
// MinScore to [0,1]; variants are filtered to the valid set (empty → ["pow"]).
func Update(ctx context.Context, pool *db.Pool, userID, siteID int64, u SiteUpdate) (Site, error) {
	variants := ParseVariants(u.Variants)
	if u.Domains == nil {
		u.Domains = []string{}
	}
	return scanOne(ctx, pool,
		`UPDATE sites SET name=$3, variant=$4, variants=$5, difficulty=$6, min_score=$7, allowed_domains=$8, theme=$9, size=$10
		 WHERE id=$1 AND user_id=$2 RETURNING `+cols,
		siteID, userID, u.Name, variants[0], variants, clampDifficulty(u.Difficulty), clampMinScore(u.MinScore), u.Domains,
		normTheme(u.Theme), normSize(u.Size))
}

// RotateSecret replaces the site's private secret, owner-scoped. Returns the new secret.
func RotateSecret(ctx context.Context, pool *db.Pool, userID, siteID int64) (string, error) {
	var secret string
	err := pool.QueryRow(ctx,
		`UPDATE sites SET secret=$3 WHERE id=$1 AND user_id=$2 RETURNING secret`,
		siteID, userID, RandToken(24)).Scan(&secret)
	return secret, err
}

// Delete removes a site, owner-scoped.
func Delete(ctx context.Context, pool *db.Pool, userID, siteID int64) error {
	tag, err := pool.Exec(ctx, `DELETE FROM sites WHERE id=$1 AND user_id=$2`, siteID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ParseDomains splits a comma/space/newline-separated list into clean host entries.
func ParseDomains(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == '\t' || r == ';'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, strings.ToLower(f))
		}
	}
	return out
}

// ListAccessibleByUser returns sites the user owns OR is a member of. Ownership is derived
// by the caller from Site.UserID == userID.
func ListAccessibleByUser(ctx context.Context, pool *db.Pool, userID int64) ([]Site, error) {
	rows, err := pool.Query(ctx,
		`SELECT `+cols+` FROM sites WHERE user_id=$1
		 UNION
		 SELECT `+colsPrefixed("s")+` FROM sites s JOIN site_members m ON m.site_id=s.id WHERE m.user_id=$1
		 ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var s Site
		if err := rows.Scan(&s.ID, &s.UserID, &s.Name, &s.SiteKey, &s.Secret, &s.Version, &s.Variant, &s.Difficulty, &s.MinScore, &s.AllowedDomains, &s.Theme, &s.Size, &s.Variants); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// colsPrefixed qualifies the column list with a table alias (for the JOIN side of a UNION).
func colsPrefixed(alias string) string {
	parts := strings.Split(cols, ",")
	for i, p := range parts {
		parts[i] = alias + "." + p
	}
	return strings.Join(parts, ",")
}

func ListByUser(ctx context.Context, pool *db.Pool, userID int64) ([]Site, error) {
	rows, err := pool.Query(ctx,
		`SELECT `+cols+` FROM sites WHERE user_id=$1 ORDER BY id DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var s Site
		if err := rows.Scan(&s.ID, &s.UserID, &s.Name, &s.SiteKey, &s.Secret, &s.Version, &s.Variant, &s.Difficulty, &s.MinScore, &s.AllowedDomains, &s.Theme, &s.Size, &s.Variants); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// GetByID returns a site only if it belongs to userID (owner scoping).
func GetByID(ctx context.Context, pool *db.Pool, id, userID int64) (Site, error) {
	return scanOne(ctx, pool, `SELECT `+cols+` FROM sites WHERE id=$1 AND user_id=$2`, id, userID)
}

func GetBySiteKey(ctx context.Context, pool *db.Pool, siteKey string) (Site, error) {
	return scanOne(ctx, pool, `SELECT `+cols+` FROM sites WHERE site_key=$1`, siteKey)
}

// GetBySiteKeyOwned resolves a site by its public key, but only for its owner. This is how
// admin routes address a site — the public key is unguessable (128-bit) and owner-scoped,
// so there are no enumerable numeric IDs in any URL.
func GetBySiteKeyOwned(ctx context.Context, pool *db.Pool, siteKey string, userID int64) (Site, error) {
	return scanOne(ctx, pool, `SELECT `+cols+` FROM sites WHERE site_key=$1 AND user_id=$2`, siteKey, userID)
}

// ---- team members ----

var (
	ErrNoSuchUser = errors.New("sites: no registered user with that email")
	ErrSelf       = errors.New("sites: you already own this site")
)

// Member is a co-user with read + config access to a site.
type Member struct {
	UserID int64
	Email  string
}

// AccessibleBySiteKey resolves a site the user may view: as owner or as a member. The
// returned bool reports ownership (members can't delete/rotate/manage the team).
func AccessibleBySiteKey(ctx context.Context, pool *db.Pool, siteKey string, userID int64) (Site, bool, error) {
	s, err := GetBySiteKey(ctx, pool, siteKey)
	if err != nil {
		return Site{}, false, ErrNotFound
	}
	if s.UserID == userID {
		return s, true, nil
	}
	var one int
	if err := pool.QueryRow(ctx,
		`SELECT 1 FROM site_members WHERE site_id=$1 AND user_id=$2`, s.ID, userID).Scan(&one); err != nil {
		return Site{}, false, ErrNotFound // not owner, not member → invisible
	}
	return s, false, nil
}

// Members lists a site's team (excludes the owner).
func Members(ctx context.Context, pool *db.Pool, siteID int64) ([]Member, error) {
	rows, err := pool.Query(ctx,
		`SELECT m.user_id, u.email FROM site_members m JOIN users u ON u.id=m.user_id
		 WHERE m.site_id=$1 ORDER BY m.added_at`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Member
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.UserID, &m.Email); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// AddMemberByEmail adds a registered user (by email) to a site's team. Owner-scoped.
func AddMemberByEmail(ctx context.Context, pool *db.Pool, siteID, ownerID int64, email string) error {
	if err := assertOwner(ctx, pool, siteID, ownerID); err != nil {
		return err
	}
	var uid int64
	if err := pool.QueryRow(ctx, `SELECT id FROM users WHERE email=$1`, strings.ToLower(strings.TrimSpace(email))).Scan(&uid); err != nil {
		return ErrNoSuchUser
	}
	if uid == ownerID {
		return ErrSelf
	}
	_, err := pool.Exec(ctx,
		`INSERT INTO site_members(site_id, user_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, siteID, uid)
	return err
}

// RemoveMember drops a member from a site's team. Owner-scoped.
func RemoveMember(ctx context.Context, pool *db.Pool, siteID, ownerID, memberID int64) error {
	if err := assertOwner(ctx, pool, siteID, ownerID); err != nil {
		return err
	}
	_, err := pool.Exec(ctx, `DELETE FROM site_members WHERE site_id=$1 AND user_id=$2`, siteID, memberID)
	return err
}

func assertOwner(ctx context.Context, pool *db.Pool, siteID, ownerID int64) error {
	var owner int64
	if err := pool.QueryRow(ctx, `SELECT user_id FROM sites WHERE id=$1`, siteID).Scan(&owner); err != nil || owner != ownerID {
		return ErrNotFound
	}
	return nil
}

func GetBySecret(ctx context.Context, pool *db.Pool, secret string) (Site, error) {
	return scanOne(ctx, pool, `SELECT `+cols+` FROM sites WHERE secret=$1`, secret)
}

func scanOne(ctx context.Context, pool *db.Pool, q string, args ...any) (Site, error) {
	var s Site
	err := pool.QueryRow(ctx, q, args...).Scan(
		&s.ID, &s.UserID, &s.Name, &s.SiteKey, &s.Secret, &s.Version, &s.Variant, &s.Difficulty, &s.MinScore, &s.AllowedDomains, &s.Theme, &s.Size, &s.Variants)
	return s, err
}

// RandToken returns nBytes of cryptographic randomness, base64url-encoded. The one
// random-token helper for the whole console.
func RandToken(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic("sites: crypto/rand failed: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// EnsureDemoSite guarantees a public demo site with the given key exists, owned by a
// placeholder demo user, so a landing's live captcha demo works out of the box. The
// secret is random — never derived from the public key. Idempotent.
func EnsureDemoSite(ctx context.Context, pool *db.Pool, key string) error {
	var exists bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sites WHERE site_key=$1)`, key).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return nil
	}
	var uid int64
	if err := pool.QueryRow(ctx,
		`INSERT INTO users(email,password_hash) VALUES('demo@haptcha.local','!')
		 ON CONFLICT(email) DO UPDATE SET email=EXCLUDED.email RETURNING id`).Scan(&uid); err != nil {
		return err
	}
	_, err := pool.Exec(ctx,
		`INSERT INTO sites(user_id,name,site_key,secret,version,variant,difficulty)
		 VALUES($1,'demo',$2,$3,'v1','pow',10)`, uid, key, RandToken(24))
	return err
}
