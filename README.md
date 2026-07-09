---
title: "haptcha-console — self-hostable CAPTCHA console (v1 PoW)"
type: readme
status: active
tags: [haptcha, haptcha-console, readme, saas]
updated: 2026-07-08
---
# haptcha-console

A self-hostable CAPTCHA service. Sign up, create a site, embed the widget, and verify
tokens server-to-server — reCAPTCHA-style. Ships **v1 Proof of Work** today (no model,
no data, no accounts on our side needed). **v2 Behavioral** shares the same integration
surface but is gated: it needs the hosted or licensed behavioral core.

> **License: Business Source License 1.1** (source-available). Use it for your own sites,
> apps, and products — including commercial ones. You may **not** offer it to third
> parties as a hosted CAPTCHA service without a commercial license. Converts to Apache
> 2.0 on the Change Date. See `LICENSE`.

## How it works (v1 PoW)

```
widget (customer site) ── GET /challenge?sitekey= ──> {nonce, difficulty}
widget solves SHA-256 leading-zero-bits PoW ── POST /token ──> {token}
customer form submits the token
customer backend ── POST /siteverify {secret, token} ──> {success}
```

The widget only ever holds the public `site_key`; the `secret` stays on the customer's
backend. PoW carries no user data.

## Run (self-host, local)

```bash
createdb haptcha_console
export DATABASE_URL="postgres://you@127.0.0.1:5432/haptcha_console?sslmode=disable"
export CONSOLE_SECRET="$(openssl rand -base64 32)"   # session signing key
go run ./cmd/console                                  # http://127.0.0.1:8792
```

Open the console → sign up → create a v1 site → copy the embed snippet.

## Embed (customer site)

```html
<script type="module" src="https://your-console/haptcha.js"></script>
<form method="post" action="/your-handler">
  <div class="haptcha" data-sitekey="YOUR_SITE_KEY" data-api="https://your-console"></div>
  <button type="submit">Submit</button>
</form>
```

The form gains a hidden `h-captcha-response` on verify. Verify it from your backend:

```
POST https://your-console/siteverify   {"secret":"…","token":"…"}  ->  {"success":true}
```

## Layout

- `db/` — Postgres pool + embedded SQL migrations (pgx).
- `auth/` — bcrypt passwords + HMAC-signed session cookie.
- `sites/` — site CRUD, public `site_key` + private `secret` generation.
- `captcha/` — per-site challenge / token / siteverify (single-use tokens, TTL).
- `pow/` — SHA-256 leading-zero-bits verify (public algorithm).
- `server/` — admin pages (`html/template`) + the public captcha API + widget serving.
- `cmd/console/` — the binary.

## Config (env; `.env.example`)

`DATABASE_URL`, `CONSOLE_SECRET` (session HMAC), `PORT` (default 8792),
`HAPTCHA_API_BASE` (external base URL for snippets). Real secrets never committed.

## Tests

```bash
go test ./...                       # unit (pow, auth)
DATABASE_URL=… go test ./...        # + db, sites, captcha, server e2e (needs Postgres)
```

## Open-core boundary

- **This console + the widget are public** (self-hostable). v1 PoW is fully self-contained.
- **Private** (hosted/commercial): billing, hosted scale, and the **v2 behavioral** detector
  (its adaptive perimeter is the moat). A v2 site connects to the hosted behavioral API.
