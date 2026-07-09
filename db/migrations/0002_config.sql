ALTER TABLE sites ADD COLUMN IF NOT EXISTS variant TEXT NOT NULL DEFAULT 'pow';
ALTER TABLE sites ADD COLUMN IF NOT EXISTS min_score REAL NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS verifications_site_ts_idx ON verifications(site_id, ts);
