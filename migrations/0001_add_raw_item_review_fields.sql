-- Applied manually to Cloudflare D1 database global-tool-radar-db.
-- Adds human-review metadata without changing existing raw_items records.
ALTER TABLE raw_items ADD COLUMN review_status TEXT NOT NULL DEFAULT 'unreviewed';
ALTER TABLE raw_items ADD COLUMN review_note TEXT;
ALTER TABLE raw_items ADD COLUMN reviewed_at TEXT;
