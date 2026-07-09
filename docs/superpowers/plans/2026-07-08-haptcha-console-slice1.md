---
title: "haptcha-console Slice 1 — Implementation Plan"
type: plan
status: active
tags: [haptcha, haptcha-console, plan, saas]
updated: 2026-07-08
---
# haptcha-console Slice 1 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans / subagent-driven-development. Steps use `- [ ]`.

**Goal:** A working v1 PoW CAPTCHA SaaS MVP: sign up → create a v1 site → embed the widget → solve PoW → server-to-server verify passes.

**Architecture:** Go stdlib `net/http` + `html/template`, Postgres via pgx, bcrypt passwords, HMAC session cookie. Per-site PoW challenge/token/verify. Public TS widget. Private `haptcha-console` repo.

**Tech Stack:** Go 1.26, `github.com/jackc/pgx/v5`, `golang.org/x/crypto/bcrypt`, TypeScript (widget).

## Global Constraints

- Private/local, **build-ahead**: no deploy, no `git init`, no real accounts created by the assistant, no plaintext passwords. Commits deferred.
- Secrets only via env (`DATABASE_URL`, `CONSOLE_SECRET`); `.env.example` placeholders; real `.env` never committed.
- No web framework — stdlib `net/http` + `html/template`.
- v2 behavioral is gated: creating a v2 site is rejected ("in development"). No fake capability.
- PoW = SHA-256 leading-zero-bits (public algorithm); console keeps its own ~20-line copy.
- `site_key` public (widget), `secret` private (server-to-server verify), both crypto-random base64url.

---

### Task 1: Scaffold + Postgres + migrations

**Files:** `go.mod`, `migrations/0001_init.sql`, `db/db.go`, `db/db_test.go`, `.env.example`, `.gitignore`

**Produces:** `db.Open(url) (*Pool, error)`, `db.Migrate(ctx, pool) error`; `Pool` wraps `*pgxpool.Pool`.

- [ ] Init module `github.com/haptcha-research-lab/haptcha-console`, `go get github.com/jackc/pgx/v5 golang.org/x/crypto/bcrypt`.
- [ ] `migrations/0001_init.sql` — the three tables from the spec (users, sites, verifications).
- [ ] `db.go`: `Open` builds a pgxpool; `Migrate` reads embedded migrations (`embed.FS`) and executes them in a transaction, idempotent via a `schema_migrations(version)` table.
- [ ] Test: `Open` against `DATABASE_URL` (skip if unset), `Migrate` twice (idempotent), insert+select a user row round-trips.
- [ ] `.env.example` + `.gitignore` (`.env`, `bin/`).

Verify: `DATABASE_URL=… go test ./db/`.

### Task 2: PoW verify

**Files:** `pow/pow.go`, `pow/pow_test.go`

**Produces:** `pow.Verify(nonce, solution string, bits int) bool`.

- [ ] Copy the SHA-256 leading-zero-bits verify (as in haptcha-server). `bits<=0` → true.
- [ ] Test: brute-force a solution at bits=8, assert Verify true; assert a harder target rejects it; disabled gate accepts.

Verify: `go test ./pow/`.

### Task 3: Auth (bcrypt + HMAC session cookie)

**Files:** `auth/auth.go`, `auth/auth_test.go`

**Produces:** `HashPassword(pw) (string,error)`, `CheckPassword(hash,pw) bool`, `Sign(uid int64, ttl) string`, `Verify(cookie, now) (uid int64, ok bool)` (HMAC keyed by `CONSOLE_SECRET`), `New(secret []byte) *Auth`.

- [ ] bcrypt hash/verify. Cookie = `base64(uid|exp)` + "." + `base64(HMAC-SHA256(secret, payload))`. Verify recomputes HMAC (constant-time compare) + checks exp.
- [ ] Test: hash≠pw, CheckPassword true/false; Sign→Verify round-trips uid; expired → not ok; tampered payload/sig → not ok.

Verify: `go test ./auth/`.

### Task 4: Sites (key/secret gen + CRUD)

**Files:** `sites/sites.go`, `sites/sites_test.go`

**Consumes:** `db.Pool`.
**Produces:** `Create(ctx, pool, userID int64, name, version string, difficulty int) (Site, error)` (rejects version!="v1" with ErrVersionUnavailable), `ListByUser(ctx,pool,userID) ([]Site,error)`, `GetByID(ctx,pool,id,userID) (Site,error)`, `GetBySiteKey(ctx,pool,siteKey) (Site,error)`. `Site{ID,UserID,Name,SiteKey,Secret,Version,Difficulty,...}`.

- [ ] `randToken(nBytes) string` = crypto/rand base64url. site_key + secret generated on Create.
- [ ] Create rejects `version != "v1"` → `ErrVersionUnavailable` ("v2 is in development").
- [ ] Test (needs DB): create a user, create a site, list returns it scoped to owner, GetBySiteKey finds it; v2 create rejected; site_key/secret unique + random.

Verify: `DATABASE_URL=… go test ./sites/`.

### Task 5: Captcha (challenge / token / siteverify)

**Files:** `captcha/captcha.go`, `captcha/captcha_test.go`

**Consumes:** `pow.Verify`, `sites.GetBySiteKey`, `db.Pool`.
**Produces:** `Service` with `Challenge(ctx, siteKey) (Challenge, error)`, `IssueToken(ctx, siteKey, nonce, solution) (token string, err error)`, `SiteVerify(ctx, secret, token) (pass bool, err error)`. In-memory single-use token store (TTL 2m). `Challenge{Nonce string; Difficulty int}`.

- [ ] Challenge: look up site by key → issue random nonce, store {siteID, difficulty} (TTL); return {nonce, difficulty}.
- [ ] IssueToken: consume nonce, `pow.Verify(nonce, solution, difficulty)`; on pass mint a single-use token bound to siteID; on fail → error/empty.
- [ ] SiteVerify: resolve site by secret, consume token, confirm token.siteID == site.id → pass; record a `verifications` row. Wrong secret / unknown token → false.
- [ ] Test: challenge issues difficulty from site; solve → token; siteverify with right secret+token true, once (single-use); wrong secret false; unknown token false.

Verify: `DATABASE_URL=… go test ./captcha/`.

### Task 6: HTTP server + admin pages

**Files:** `server/server.go`, `server/handlers.go`, `server/handlers_test.go`, `templates/*.html`, `cmd/console/main.go`

**Consumes:** all packages above.
**Produces:** `server.New(pool, auth, captcha) http.Handler`. Routes: `GET/POST /signup`, `GET/POST /login`, `POST /logout`, `GET /dashboard`, `GET/POST /sites/new`, `GET /sites/{id}`, and captcha API `GET /challenge`, `POST /token`, `POST /siteverify`, static widget + `/haptcha.js`.

- [ ] Auth middleware: authed pages require a valid session cookie → else 302 /login. Captcha API routes are public.
- [ ] Handlers: signup (validate, hash, insert, set session), login, logout; dashboard (list sites), sites/new (create, reject v2), sites/{id} (snippet + reveal secret + stats).
- [ ] Templates styled with the landing tokens (grid, mono, two signals). CSRF-lite: same-site cookie + POST only.
- [ ] Test (httptest + DB): signup → 302 dashboard w/ cookie; unauth /dashboard → 302 login; create v1 site → appears in dashboard; create v2 → rejected message; full captcha API: challenge→token→siteverify true.
- [ ] `cmd/console/main.go`: read env, open+migrate db, listen `:8792`.

Verify: `DATABASE_URL=… go test ./server/` + manual `go run ./cmd/console`.

### Task 7: Widget (public)

**Files:** `research/haptcha-widget/{package.json,tsconfig.json,src/widget.ts}`, `research/haptcha-widget/test/widget.test.mjs`

**Produces:** a script that reads `data-sitekey`, renders a button, runs the v1 flow (challenge → WebCrypto solve → /token), writes the token into a hidden `h-captcha-response` input.

- [ ] `widget.ts`: on load, find `.haptcha` elements; fetch `${api}/challenge?sitekey=`, solve PoW (SHA-256 leading-zero-bits via WebCrypto), POST `/token`, set hidden input + a ✓ state.
- [ ] Test: stub fetch (challenge + token), a jsdom-free DOM stub; assert it solves and writes the token; solver matches the server rule (verify with node:crypto).
- [ ] e2e (Playwright, in console/): serve a host page embedding the widget against a running console + test DB → widget solves → token → `/siteverify` true.

Verify: `tsc && node test/widget.test.mjs`; console e2e.

### Task 8: Repo-map + README

**Files:** `research-lab/haptcha-console/README.md`, update root `README.md` MOC + `CLAUDE.md` repo table.

- [ ] README: what it is (PRIVATE SaaS/console), run (local Postgres, env), the v1 flow, v2 gated, boundary (widget public).
- [ ] Add `haptcha-console` (PRIV) to the repo map.

## Self-Review

**Spec coverage:** db+migrations (T1), pow (T2), auth (T3), sites incl v2-gate (T4), captcha challenge/token/siteverify (T5), admin pages + api + middleware (T6), public widget (T7), boundary/README (T8). All spec sections covered.

**Placeholders:** none — each task names concrete functions, files, tests, verify commands.

**Type consistency:** `db.Pool` used T1/T4/T5/T6; `sites.Site` fields consistent T4→T5→T6; `captcha.Service` methods consistent T5→T6→T7; `auth` sign/verify consistent T3→T6.
