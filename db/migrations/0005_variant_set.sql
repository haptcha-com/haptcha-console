-- A site can allow more than one challenge variant; the server rotates among them per
-- challenge (dynamic difficulty of a different kind — a bot must handle the whole set).
-- The single `variant` column stays as the primary/fallback for backward compatibility.
ALTER TABLE sites ADD COLUMN IF NOT EXISTS variants TEXT[] NOT NULL DEFAULT '{}';
UPDATE sites SET variants = ARRAY[variant] WHERE variants = '{}';
