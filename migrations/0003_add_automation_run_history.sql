-- Durable execution history for unattended automation.
-- Safe to apply more than once.
CREATE TABLE IF NOT EXISTS automation_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_name TEXT NOT NULL,
  trigger_source TEXT NOT NULL DEFAULT 'cron',
  status TEXT NOT NULL CHECK (status IN ('running','success','partial','failed','skipped')),
  started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  finished_at TEXT,
  summary_json TEXT,
  error_text TEXT
);

CREATE INDEX IF NOT EXISTS idx_automation_runs_task_started
  ON automation_runs (task_name, started_at DESC);

CREATE INDEX IF NOT EXISTS idx_automation_runs_status_started
  ON automation_runs (status, started_at DESC);
