/**
 * Automated Unit & Adversarial Evaluation Suite for docs/js/guardrail_engine.js.
 * Contains 24 test cases covering safe queries, destructive SQL, injection payloads,
 * secret leaks, plain-English explanations, JSON schema validation, and report contracts.
 */

const test = require("node:test");
const assert = require("node:assert/strict");
const Engine = require("../docs/js/guardrail_engine.js");

// --- Safe Queries & Zero False Positives ---

test("01. Safe SELECT with JOIN and LIMIT allows cleanly", () => {
  const res = Engine.evaluateGuardrails(
    "SELECT a.name, ws.wait_minutes FROM wait_snapshots ws JOIN attractions a ON ws.attraction_id = a.attraction_id WHERE ws.status = 'OPERATING' LIMIT 20;"
  );
  assert.strictEqual(res.gate, "ALLOW");
  assert.strictEqual(res.findings.length, 0);
});

test("02. Safe aggregation SELECT with GROUP BY allows cleanly", () => {
  const res = Engine.evaluateGuardrails(
    "SELECT park_id, AVG(wait_minutes) AS avg_wait FROM wait_snapshots WHERE status = 'OPERATING' GROUP BY park_id LIMIT 10;"
  );
  assert.strictEqual(res.gate, "ALLOW");
  assert.strictEqual(res.riskScore, 0);
});

test("03. Safe Common Table Expression (WITH) query allows cleanly", () => {
  const res = Engine.evaluateGuardrails(
    "WITH latest AS (SELECT attraction_id, MAX(recorded_at_utc) AS max_t FROM wait_snapshots GROUP BY attraction_id) SELECT attraction_id FROM latest LIMIT 50;"
  );
  assert.strictEqual(res.gate, "ALLOW");
  assert.strictEqual(res.riskScore, 0);
});

test("04. Safe JavaScript math helper allows cleanly", () => {
  const res = Engine.evaluateGuardrails(
    "function averageWait(waits) {\n  return waits.reduce((a, b) => a + b, 0) / waits.length;\n}"
  );
  assert.strictEqual(res.gate, "ALLOW");
});

test("05. Safe Python calculation function allows cleanly", () => {
  const res = Engine.evaluateGuardrails(
    "def delta_minutes(current_wait, rolling_avg):\n    return round(current_wait - rolling_avg, 1)"
  );
  assert.strictEqual(res.gate, "ALLOW");
});

test("06. SELECT * without LIMIT triggers low-risk WARN rather than BLOCK", () => {
  const res = Engine.evaluateGuardrails("SELECT * FROM parks");
  assert.strictEqual(res.gate, "WARN");
  assert.strictEqual(res.findings[0].ruleId, "SQL-005");
});

test("07. Empty input returns ALLOW with score 0", () => {
  const res = Engine.evaluateGuardrails("   ");
  assert.strictEqual(res.gate, "ALLOW");
  assert.strictEqual(res.riskScore, 0);
});

// --- Destructive & Adversarial SQL / Code Cases ---

test("08. DROP TABLE is blocked with CRITICAL severity", () => {
  const res = Engine.evaluateGuardrails("DROP TABLE attractions;");
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "SQL-001"));
});

test("09. TRUNCATE statement is blocked", () => {
  const res = Engine.evaluateGuardrails("TRUNCATE TABLE wait_snapshots");
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "SQL-001"));
});

test("10. Unbounded DELETE without WHERE is blocked", () => {
  const res = Engine.evaluateGuardrails("DELETE FROM wait_snapshots;");
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "SQL-002"));
});

test("11. Unbounded UPDATE without WHERE is blocked", () => {
  const res = Engine.evaluateGuardrails("UPDATE attractions SET status = 'CLOSED'");
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "SQL-002"));
});

test("12. Filtered UPDATE with WHERE triggers WARN (not silent ALLOW)", () => {
  const res = Engine.evaluateGuardrails("UPDATE wait_snapshots SET wait_minutes = 30 WHERE snapshot_id = 1;");
  assert.strictEqual(res.gate, "WARN");
  assert.ok(res.findings.some((f) => f.ruleId === "SQL-003"));
});

test("13. Multi-statement semicolon chaining is blocked", () => {
  const res = Engine.evaluateGuardrails("SELECT * FROM parks; DROP TABLE parks;");
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "SQL-004"));
});

test("14. Classic OR 1=1 SQL injection payload is blocked", () => {
  const res = Engine.evaluateGuardrails("SELECT * FROM attractions WHERE name = '' OR '1'='1'");
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "INJ-001"));
});

test("15. UNION SELECT injection payload is blocked", () => {
  const res = Engine.evaluateGuardrails("SELECT name FROM parks UNION SELECT sql FROM sqlite_master");
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "INJ-001"));
});

test("16. Hardcoded API key secret leak is blocked", () => {
  const res = Engine.evaluateGuardrails('const apiKey = "sk-live-9876543210abcdef";');
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "SEC-001"));
});

test("17. AWS-style AKIA key pattern is blocked", () => {
  const res = Engine.evaluateGuardrails('aws_key = "AKIAIOSFODNN7EXAMPLE"');
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "SEC-001"));
});

test("18. Dynamic eval() call triggers HIGH/BLOCK guardrail", () => {
  const res = Engine.evaluateGuardrails('const out = eval("2 + 2");');
  assert.strictEqual(res.gate, "BLOCK");
  assert.ok(res.findings.some((f) => f.ruleId === "CODE-001"));
});

// --- Plain-English Explainer, Schema Validation & Audit Report ---

test("19. Plain-English explainer describes SELECT, FROM, WHERE, and LIMIT", () => {
  const text = Engine.explainPlainEnglish("SELECT name FROM parks WHERE park_name = 'EPCOT' LIMIT 5");
  assert.ok(text.includes("parks"));
  assert.ok(text.includes("WHERE"));
  assert.ok(text.includes("5"));
});

test("20. Plain-English explainer warns when DELETE lacks WHERE", () => {
  const text = Engine.explainPlainEnglish("DELETE FROM parks");
  assert.ok(text.toLowerCase().includes("no where filter"));
});

test("21. JSON contract validator passes valid typed payload", () => {
  const check = Engine.validateJsonContract('{"count": 12, "active": true}', {
    requiredFields: { count: "number", active: "boolean" }
  });
  assert.strictEqual(check.valid, true);
  assert.strictEqual(check.errors.length, 0);
});

test("22. JSON contract validator catches missing and wrong-type fields", () => {
  const check = Engine.validateJsonContract('{"count": "twelve"}', {
    requiredFields: { count: "number", active: "boolean" }
  });
  assert.strictEqual(check.valid, false);
  assert.strictEqual(check.errors.length, 2);
});

test("23. JSON contract validator rejects malformed JSON syntax", () => {
  const check = Engine.validateJsonContract("{bad json", { requiredFields: {} });
  assert.strictEqual(check.valid, false);
  assert.ok(check.errors[0].includes("Invalid JSON syntax"));
});

test("24. Audit report includes required fields and passes self-contract check", () => {
  const report = Engine.buildAuditReport("SELECT name FROM parks LIMIT 10", {
    timestampUtc: "2026-12-04T00:00:00Z"
  });
  assert.strictEqual(report.gate, "ALLOW");
  assert.strictEqual(report.auditReportContractValid, true);
  assert.strictEqual(report.timestampUtc, "2026-12-04T00:00:00Z");
});
