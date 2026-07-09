-- Analytics depth + widget appearance.
-- verifications gains the score and origin host so the console can show pass/fail over
-- time, per-hostname breakdowns, and a recent-events log. Score is nullable: NULL means
-- the challenge shipped no behavioral trace (PoW-only).
ALTER TABLE verifications ADD COLUMN IF NOT EXISTS score    DOUBLE PRECISION;
ALTER TABLE verifications ADD COLUMN IF NOT EXISTS hostname TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS verifications_site_host_idx ON verifications(site_id, hostname);

-- sites gains customer-facing widget appearance (Turnstile-style): theme + size, applied
-- by the widget at render. auto = follow the host page / OS.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS theme TEXT NOT NULL DEFAULT 'auto';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS size  TEXT NOT NULL DEFAULT 'normal';
