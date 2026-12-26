import { readFileSync, existsSync } from "node:fs";

let failed = false;
function fail(message) {
  console.error("FAIL: " + message);
  failed = true;
}
function pass(message) {
  console.log("PASS: " + message);
}

for (const file of ["worker.js", "index.html", ".github/workflows/deploy.yml"]) {
  if (!existsSync(file)) fail("Required project file is missing: " + file);
  else pass("Found " + file);
}

if (existsSync("worker.js")) {
  const worker = readFileSync("worker.js", "utf8");
  const checks = [
    ["Worker fetch handler", /async fetch\s*\(/],
    ["Worker scheduled handler", /async scheduled\s*\(/],
    ["Rule-based auto-review pipeline", /runRuleBasedAutoReview\s*\(/],
    ["Similarity review pipeline", /runSimilarityReview\s*\(/],
    ["Health endpoint", /path\s*===\s*["']\/api\/health["']/],
  ];
  for (const [label, pattern] of checks) {
    if (!pattern.test(worker)) fail("Missing expected capability: " + label);
    else pass("Detected " + label);
  }
}

if (existsSync("index.html")) {
  const html = readFileSync("index.html", "utf8");
  if (!/<html[\s>]/i.test(html)) fail("index.html has no HTML root element");
  else pass("Website HTML root is present");
  if (!/<\/html\s*>/i.test(html)) fail("index.html has no closing html tag");
  else pass("Website HTML closing tag is present");
}

if (failed) {
  console.error("Project integrity checks failed.");
  process.exit(1);
}
console.log("All project integrity checks passed.");

if (existsSync("migrations/0003_add_automation_run_history.sql")) {
  const migration = readFileSync("migrations/0003_add_automation_run_history.sql", "utf8");
  if (!/CREATE TABLE IF NOT EXISTS automation_runs/i.test(migration)) fail("Automation run history migration is missing");
  else pass("Automation run history migration is present");
} else {
  fail("Automation run history migration is missing");
}

if (existsSync("worker.js")) {
  const worker = readFileSync("worker.js", "utf8");
  if (!/INSERT INTO automation_runs/.test(worker)) fail("Scheduled automation does not record run start");
  else pass("Scheduled automation records run start");
  if (!/UPDATE automation_runs SET status/.test(worker)) fail("Scheduled automation does not record run completion");
  else pass("Scheduled automation records run completion");
}
