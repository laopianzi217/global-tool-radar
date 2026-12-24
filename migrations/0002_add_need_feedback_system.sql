-- 0002_add_need_feedback_system.sql
-- Adds the first-stage data model for anonymous and future registered-user feedback.
-- This migration does not alter existing Needs, Raw Items, Opportunities, or scores.
-- Apply manually to Cloudflare D1 after reviewing the migration.

CREATE TABLE IF NOT EXISTS need_feedback (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  need_id INTEGER NOT NULL REFERENCES needs(id) ON DELETE RESTRICT,
  respondent_type TEXT NOT NULL CHECK (respondent_type IN ('visitor', 'registered_user')),
  respondent_key TEXT NOT NULL,
  user_id TEXT,
  experienced TEXT NOT NULL CHECK (experienced IN ('yes', 'no', 'not_sure')),
  frequency TEXT NOT NULL CHECK (frequency IN ('daily', 'weekly', 'monthly', 'rarely')),
  impact TEXT NOT NULL CHECK (impact IN ('low', 'medium', 'high')),
  solution_interest TEXT NOT NULL CHECK (solution_interest IN ('yes', 'no', 'not_sure')),
  current_workaround TEXT,
  tools_currently_used TEXT,
  willingness_to_pay TEXT CHECK (willingness_to_pay IS NULL OR willingness_to_pay IN ('yes', 'maybe', 'no')),
  source_page TEXT,
  review_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (review_status IN ('pending', 'approved', 'rejected', 'spam')),
  cycle_number INTEGER NOT NULL DEFAULT 1 CHECK (cycle_number >= 1),
  previous_feedback_id INTEGER REFERENCES need_feedback(id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CHECK (
    (respondent_type = 'visitor' AND user_id IS NULL) OR
    (respondent_type = 'registered_user' AND user_id IS NOT NULL)
  )
);

CREATE INDEX IF NOT EXISTS idx_need_feedback_need_review_created
  ON need_feedback(need_id, review_status, created_at);
CREATE INDEX IF NOT EXISTS idx_need_feedback_respondent_need_created
  ON need_feedback(respondent_key, need_id, created_at);
CREATE INDEX IF NOT EXISTS idx_need_feedback_previous
  ON need_feedback(previous_feedback_id);

CREATE TABLE IF NOT EXISTS feedback_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  feedback_id INTEGER NOT NULL REFERENCES need_feedback(id) ON DELETE CASCADE,
  event_type TEXT NOT NULL CHECK (event_type IN ('created', 'updated', 'resubmitted')),
  before_json TEXT,
  after_json TEXT NOT NULL,
  actor_type TEXT NOT NULL CHECK (actor_type IN ('visitor', 'registered_user', 'admin', 'system')),
  actor_key TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_feedback_history_feedback_created
  ON feedback_history(feedback_id, created_at);

CREATE TABLE IF NOT EXISTS feedback_comments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  feedback_id INTEGER NOT NULL UNIQUE REFERENCES need_feedback(id) ON DELETE CASCADE,
  comment_text TEXT NOT NULL CHECK (length(comment_text) BETWEEN 1 AND 2000),
  moderation_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (moderation_status IN ('pending', 'approved', 'rejected', 'removed')),
  moderated_at TEXT,
  moderated_by TEXT,
  public_at TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_feedback_comments_status_created
  ON feedback_comments(moderation_status, created_at);

CREATE TABLE IF NOT EXISTS feedback_moderation_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  feedback_id INTEGER NOT NULL REFERENCES need_feedback(id) ON DELETE RESTRICT,
  comment_id INTEGER REFERENCES feedback_comments(id) ON DELETE SET NULL,
  action TEXT NOT NULL CHECK (action IN (
    'approve_feedback',
    'reject_feedback',
    'mark_spam',
    'approve_comment',
    'reject_comment',
    'remove_comment'
  )),
  actor TEXT NOT NULL DEFAULT 'authenticated_admin_session',
  notes TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_feedback_moderation_feedback_created
  ON feedback_moderation_logs(feedback_id, created_at);

CREATE TABLE IF NOT EXISTS need_score_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  need_id INTEGER NOT NULL REFERENCES needs(id) ON DELETE RESTRICT,
  previous_frequency_score REAL NOT NULL CHECK (previous_frequency_score BETWEEN 0 AND 100),
  previous_demand_score REAL NOT NULL CHECK (previous_demand_score BETWEEN 0 AND 100),
  previous_urgency_score REAL NOT NULL CHECK (previous_urgency_score BETWEEN 0 AND 100),
  frequency_score REAL NOT NULL CHECK (frequency_score BETWEEN 0 AND 100),
  demand_score REAL NOT NULL CHECK (demand_score BETWEEN 0 AND 100),
  urgency_score REAL NOT NULL CHECK (urgency_score BETWEEN 0 AND 100),
  frequency_rationale TEXT,
  demand_rationale TEXT,
  urgency_rationale TEXT,
  scored_by TEXT NOT NULL DEFAULT 'authenticated_admin_session',
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_need_score_history_need_created
  ON need_score_history(need_id, created_at);
