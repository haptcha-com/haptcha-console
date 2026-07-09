-- Team access: a site can be shared with other registered users. The owner (sites.user_id)
-- can add/remove members; members get read + config access, never delete/rotate/team.
CREATE TABLE IF NOT EXISTS site_members (
  site_id  BIGINT NOT NULL REFERENCES sites(id) ON DELETE CASCADE,
  user_id  BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  added_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (site_id, user_id)
);
CREATE INDEX IF NOT EXISTS site_members_user_idx ON site_members(user_id);
