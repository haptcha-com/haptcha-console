package db

import (
	"context"
	"os"
	"testing"
)

// testURL returns DATABASE_URL or skips (DB tests need a real Postgres).
func testURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		t.Skip("DATABASE_URL not set — skipping DB test")
	}
	return url
}

func TestMigrateIdempotentAndRoundtrip(t *testing.T) {
	ctx := context.Background()
	pool, err := Open(ctx, testURL(t))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pool.Close()

	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := Migrate(ctx, pool); err != nil {
		t.Fatalf("migrate (second, idempotent): %v", err)
	}

	// Insert + select a user round-trips; clean up after.
	email := "roundtrip@test.local"
	pool.Exec(ctx, `DELETE FROM users WHERE email=$1`, email)
	var id int64
	if err := pool.QueryRow(ctx,
		`INSERT INTO users(email, password_hash) VALUES($1,$2) RETURNING id`,
		email, "x").Scan(&id); err != nil {
		t.Fatalf("insert: %v", err)
	}
	var got string
	if err := pool.QueryRow(ctx, `SELECT email FROM users WHERE id=$1`, id).Scan(&got); err != nil {
		t.Fatalf("select: %v", err)
	}
	if got != email {
		t.Fatalf("roundtrip email = %q", got)
	}
	pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, id)
}
