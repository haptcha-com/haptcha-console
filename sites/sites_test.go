package sites

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/haptcha-com/haptcha-console/db"
)

func testPool(t *testing.T) (*db.Pool, int64) {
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
	if err := db.Migrate(ctx, pool); err != nil {
		t.Fatal(err)
	}
	var uid int64
	err = pool.QueryRow(ctx,
		`INSERT INTO users(email,password_hash) VALUES($1,'x') RETURNING id`,
		"sites-test-"+RandToken(6)+"@t.local").Scan(&uid)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Exec(context.Background(), `DELETE FROM users WHERE id=$1`, uid); pool.Close() })
	return pool, uid
}

func TestCreateAndList(t *testing.T) {
	pool, uid := testPool(t)
	ctx := context.Background()
	s, err := Create(ctx, pool, uid, "My Site", []string{"pow"}, 12, nil)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if s.SiteKey == "" || s.Secret == "" || s.SiteKey == s.Secret {
		t.Fatalf("bad key/secret: %+v", s)
	}
	list, err := ListByUser(ctx, pool, uid)
	if err != nil || len(list) != 1 || list[0].ID != s.ID {
		t.Fatalf("list: %v %+v", err, list)
	}
	got, err := GetBySiteKey(ctx, pool, s.SiteKey)
	if err != nil || got.ID != s.ID {
		t.Fatalf("by site key: %v %+v", err, got)
	}
	// owner scoping: another user's id can't fetch it
	if _, err := GetByID(ctx, pool, s.ID, uid+99999); err == nil {
		t.Fatal("GetByID must be owner-scoped")
	}
}

func TestVariantSetFilters(t *testing.T) {
	pool, uid := testPool(t)
	ctx := context.Background()
	// unknown variants are filtered out; an all-invalid set falls back to pow
	s, err := Create(ctx, pool, uid, "beta", []string{"spinning-cube"}, 12, nil)
	if err != nil || len(s.Variants) != 1 || s.Variants[0] != "pow" {
		t.Fatalf("all-invalid must fall back to [pow], got %+v (%v)", s.Variants, err)
	}
	// a mixed set keeps only the valid ones, in canonical order
	s2, err := Create(ctx, pool, uid, "multi", []string{"grid", "nope", "pow"}, 12, nil)
	if err != nil || len(s2.Variants) != 2 || s2.Variants[0] != "pow" || s2.Variants[1] != "grid" {
		t.Fatalf("mixed set must keep valid in canonical order, got %+v (%v)", s2.Variants, err)
	}
	if s2.Variant != "pow" { // primary column tracks the first
		t.Fatalf("primary variant must be first of set, got %q", s2.Variant)
	}
}

func TestUpdateRotateDelete(t *testing.T) {
	pool, uid := testPool(t)
	ctx := context.Background()
	s, err := Create(ctx, pool, uid, "a", []string{"pow"}, 12, nil)
	if err != nil {
		t.Fatal(err)
	}
	// clamps: difficulty 99 -> 24, min score 3 -> 1
	got, err := Update(ctx, pool, uid, s.ID, SiteUpdate{
		Name: "b", Variants: []string{"slider"}, Difficulty: 99, MinScore: 3, Domains: []string{"x.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "b" || got.Variant != "slider" || got.Difficulty != 24 || got.MinScore != 1 || len(got.AllowedDomains) != 1 {
		t.Fatalf("update: %+v", got)
	}
	// an all-invalid update set falls back to pow rather than erroring
	if g, err := Update(ctx, pool, uid, s.ID, SiteUpdate{Name: "b", Variants: []string{"nope"}}); err != nil || g.Variant != "pow" {
		t.Fatalf("bad variant on update must fall back to pow: %+v %v", g, err)
	}
	// owner scoping on all three mutations
	if _, err := Update(ctx, pool, uid+9999, s.ID, SiteUpdate{Name: "x", Variants: []string{"pow"}}); err == nil {
		t.Fatal("update must be owner-scoped")
	}
	if _, err := RotateSecret(ctx, pool, uid+9999, s.ID); err == nil {
		t.Fatal("rotate must be owner-scoped")
	}
	if err := Delete(ctx, pool, uid+9999, s.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete must be owner-scoped: %v", err)
	}
	newSecret, err := RotateSecret(ctx, pool, uid, s.ID)
	if err != nil || newSecret == s.Secret || newSecret == "" {
		t.Fatalf("rotate: %v %q", err, newSecret)
	}
	if err := Delete(ctx, pool, uid, s.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := GetByID(ctx, pool, s.ID, uid); err == nil {
		t.Fatal("site should be gone")
	}
}

func TestAllowsOrigin(t *testing.T) {
	open := Site{}
	if !open.AllowsOrigin("anything.com") || !open.AllowsOrigin("") {
		t.Fatal("empty allow-list should permit any origin")
	}
	s := Site{AllowedDomains: []string{"example.com", "*.app.com"}}
	cases := map[string]bool{
		"example.com":     true,
		"sub.example.com": false, // no wildcard on example.com
		"app.com":         true,  // *.app.com matches the apex too
		"a.app.com":       true,
		"b.a.app.com":     true,
		"evil.com":        false,
		"":                false, // restricted site rejects an unknown origin
	}
	for host, want := range cases {
		if got := s.AllowsOrigin(host); got != want {
			t.Errorf("AllowsOrigin(%q)=%v, want %v", host, got, want)
		}
	}
}

func TestParseDomains(t *testing.T) {
	got := ParseDomains("Example.com, *.app.com\n foo.io;bar.io")
	want := []string{"example.com", "*.app.com", "foo.io", "bar.io"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v want %v", got, want)
		}
	}
	if len(ParseDomains("   ")) != 0 {
		t.Fatal("blank should parse to empty")
	}
}

func TestKeysAreUnique(t *testing.T) {
	pool, uid := testPool(t)
	ctx := context.Background()
	a, err := Create(ctx, pool, uid, "a", []string{"pow"}, 12, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Create(ctx, pool, uid, "b", []string{"pow"}, 12, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.SiteKey == b.SiteKey || a.Secret == b.Secret {
		t.Fatal("keys/secrets must be unique across sites")
	}
}
