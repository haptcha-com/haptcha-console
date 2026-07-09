---
title: "Design — haptcha-console (PoW-CAPTCHA SaaS + admin)"
type: spec
status: active
tags:
  - haptcha
  - haptcha-console
  - spec
  - saas
updated: 2026-07-08
---
# Design — haptcha-console (CAPTCHA SaaS + admin)

Date: 2026-07-08 · Repo: `research-lab/haptcha-console` (PRIVATE — commercial/operational)

## Overview

A multi-tenant CAPTCHA service that site owners install on their own sites, reCAPTCHA-
style: sign up, create a site, drop in an embeddable widget with a public site key, and
verify tokens server-to-server with a private secret. The project's admin dashboard lives
here (the site becomes the console). Two captcha versions share one integration surface:

- **v1 — Proof of Work.** A SHA-256 leading-zero-bits challenge the browser solves before
  it gets a token. Ships now: no model, no human data, no IRB — just the economic gate.
- **v2 — Behavioral.** The sensorimotor detector (the research track). Same integration
  contract, but gated as **in development** until a trained model exists — never offered
  as a production option yet.

Reuses what exists: `haptcha-server`'s PoW verify logic and the client's WebCrypto solver.
New here: multi-tenant site keys + config, auth, admin dashboard, storage, the widget.

Private/local, **build-ahead** — nothing is deployed; it runs against a local Postgres.

## Goals

- A working v1 PoW captcha a site owner can embed and verify, end to end.
- Self-service: sign up, create sites, get an embed snippet and keys, see basic usage.
- One integration surface for both versions (v2 slots in later without changing the API).
- Clean boundary: the console + DB + admin are private; only the widget is public.

## Non-goals

- No deployment, no real accounts created by the assistant, no plaintext passwords.
- v2 behavioral is not production-available (no model yet) — selectable but gated.
- No billing, no email verification, no password reset in the MVP (Slice 2+).
- No framework: Go stdlib `net/http` + `html/template`, minimal JS.

## Architecture

```
research-lab/haptcha-console/           PRIVATE — Go
  cmd/console/main.go                   wire db + routes, listen
  db/                                   pgx pool, migrations (SQL), queries
  auth/                                 signup, login, session cookie (bcrypt + HMAC)
  sites/                                site CRUD, site_key/secret generation
  captcha/                              per-site challenge/verify; version dispatch (reuse pow)
  admin/                                authed html/template pages (dashboard)
  templates/                            server-rendered admin + auth pages
  migrations/                           0001_init.sql ...

research/haptcha-widget/                PUBLIC — TypeScript/JS
  embeddable widget: renders, fetches challenge, solves PoW, emits token
```

- PoW verification is the SHA-256 leading-zero-bits algorithm the server already uses.
  `captcha` reimplements it locally (~20 trivial, public lines) rather than coupling two
  private repos — the algorithm is open by design (Kerckhoffs), so duplication is cheaper
  than a cross-repo dependency.
- Postgres via `github.com/jackc/pgx/v5` (pure Go, no cgo).
- Passwords via `golang.org/x/crypto/bcrypt`. Sessions are an HMAC-signed cookie carrying
  the user id + expiry (no server-side session table needed for the MVP).

## Data model (Postgres)

```sql
CREATE TABLE users (
  id            BIGSERIAL PRIMARY KEY,
  email         TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sites (
  id              BIGSERIAL PRIMARY KEY,
  user_id         BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,
  site_key        TEXT UNIQUE NOT NULL,      -- public, embedded in the widget
  secret          TEXT NOT NULL,             -- private, used server-to-server on /siteverify
  version         TEXT NOT NULL DEFAULT 'v1',-- 'v1' (pow) | 'v2' (behavioral, gated)
  difficulty      INT  NOT NULL DEFAULT 12,  -- PoW leading zero bits
  allowed_domains TEXT[] NOT NULL DEFAULT '{}',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE verifications (
  id       BIGSERIAL PRIMARY KEY,
  site_id  BIGINT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  ts       TIMESTAMPTZ NOT NULL DEFAULT now(),
  outcome  BOOLEAN NOT NULL            -- pass/fail, for basic stats
);
```

`site_key` and `secret` are random (crypto/rand, base64url). The secret is shown once on
creation and stored; the widget only ever sees `site_key`.

## Captcha flow (v1 PoW)

Same shape as the existing server, now keyed by site:

1. **Widget** on the host page loads with `site_key` → `GET /challenge?sitekey=…` →
   `{nonce, difficulty}` (difficulty from the site's config).
2. Widget solves the PoW (WebCrypto SHA-256 loop) → `POST /token {sitekey, nonce, solution}`
   → server verifies and returns an opaque single-use token bound to that solve.
3. Host form submits the token; the host's backend calls `POST /siteverify {secret, token}`
   → server checks the secret matches the site, the token is valid, unused, unexpired →
   `{success: true|false}` and records a `verifications` row.

**v2 (behavioral)** uses the identical contract, but the widget collects a trace instead of
solving PoW and the server scores it. In the MVP the console refuses to create or serve a
v2 site for production (returns "v2 is in development"), so the surface exists without a
fake capability.

## Auth

- **Signup**: email + password → bcrypt hash → `users` row. Basic validation (email shape,
  password length). No email verification in the MVP.
- **Login**: verify bcrypt → set an HMAC-signed session cookie (`uid|exp|sig`, HttpOnly,
  SameSite=Lax, Secure when TLS). Logout clears it.
- **Middleware**: authed routes require a valid session; admin pages 302 to /login otherwise.
- The session HMAC key and DB URL come from env (`CONSOLE_SECRET`, `DATABASE_URL`), never
  committed; `.env.example` has placeholders.

## Admin dashboard (server-rendered)

Authed pages, styled with the landing's design tokens (grid, mono labels, two signals):

- `/signup`, `/login`, `/logout`
- `/dashboard` — list the user's sites (name, version, site_key, created).
- `/sites/new` — create a site (name, version [v1 | v2-disabled], difficulty).
- `/sites/:id` — details: the embed snippet, the site_key, reveal-secret-once, basic stats
  (total verifications, pass rate) from `verifications`.

## Widget (public)

A small script the host includes: `<script src=".../haptcha.js" data-sitekey="…"></script>`
plus a `<div class="haptcha"></div>`. It renders a checkbox/button, runs the v1 flow, and
writes the token into a hidden input (`h-captcha-response`, reCAPTCHA-familiar) for the host
form to submit. De-identified: PoW carries no user data. Built from TypeScript, shipped as
one JS file.

## Configuration (env; `.env.example` placeholders only)

```
DATABASE_URL=postgres://user:pass@127.0.0.1:5432/haptcha_console
CONSOLE_SECRET=<random 32+ bytes, base64>   # session HMAC
PORT=8792
```

Real `.env` never committed. Local dev uses the running Postgres (a `haptcha_console` DB).

## Testing

- **db**: migrations apply; user + site queries round-trip (against a test DB / txn rollback).
- **auth**: signup hashes, login verifies, bad password rejected; session cookie signs and
  validates; tampered cookie rejected.
- **sites**: key/secret generation is unique and random; create/list scoped to the owner.
- **captcha**: challenge issues per-site difficulty; token single-use; `/siteverify` passes
  only with the right secret + a valid unused token; wrong secret → false.
- **e2e**: signup → create v1 site → widget solves (headless) → token → /siteverify true.
  (Playwright drives the widget on a test host page, as in collect-app.)
- v2 create is rejected in the MVP — asserted, not silently allowed.

## Slices

- **Slice 1 (this spec's implementable core, shippable MVP):** db + migrations, auth,
  sites CRUD, admin dashboard, v1 challenge/token/siteverify, widget. End to end: sign up →
  create a v1 site → embed → solve → verify.
- **Slice 2 (later):** richer stats + charts, allowed-domains enforcement on challenge,
  rate limiting, v2 wiring behind the model gate, password reset / email verification,
  API keys rotation.

## Boundary & honesty

- `haptcha-console` (backend + admin + DB) is **PRIVATE** — a new private repo in the map
  (commercial/operational moat, alongside haptcha-server).
- The **widget is PUBLIC** (like haptcha-client) — it must be, it runs on third-party sites.
- v2 is never presented as working until a real model exists (no fake capability, no fake
  numbers). PoW (v1) is honestly just an economic gate, not behavioral detection.
- Build-ahead: no deploy, no real accounts created by the assistant, secrets only via env.

## Repo-map note

Adds `haptcha-console` (PRIVATE) to the workspace map in CLAUDE.md / root MOC. Not
`git init`-ed until the user triggers it; this spec is written, not committed.
