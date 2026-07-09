CREATE TABLE IF NOT EXISTS users (
  id            BIGSERIAL PRIMARY KEY,
  email         TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sites (
  id              BIGSERIAL PRIMARY KEY,
  user_id         BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name            TEXT NOT NULL,
  site_key        TEXT UNIQUE NOT NULL,
  secret          TEXT NOT NULL,
  version         TEXT NOT NULL DEFAULT 'v1',
  difficulty      INT  NOT NULL DEFAULT 12,
  allowed_domains TEXT[] NOT NULL DEFAULT '{}',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS verifications (
  id       BIGSERIAL PRIMARY KEY,
  site_id  BIGINT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  ts       TIMESTAMPTZ NOT NULL DEFAULT now(),
  outcome  BOOLEAN NOT NULL
);
