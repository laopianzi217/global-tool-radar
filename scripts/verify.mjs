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
