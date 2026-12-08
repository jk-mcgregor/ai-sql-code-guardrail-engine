# Deterministic AI Output & SQL Guardrail Engine

A deterministic AI output guardrail engine, JSON schema validator, and plain-English SQL/code explainer that runs in the browser with zero external dependencies or API calls.

When AI agents generate SQL queries, Python/JavaScript code, or JSON payloads, they can produce destructive statements, leak secrets, or break data contracts. This engine inspects inputs before execution using fast, predictable rules.

---

## Problem -> Approach -> Engineering Trade-offs

### The Problem
AI models can generate harmful or broken outputs even when prompted carefully:
* A model might write `DELETE FROM orders;` without a `WHERE` clause or chain `SELECT 1; DROP TABLE users;`.
* A model might paste a hardcoded API key or secret token into generated code.
* A model might return JSON with missing required fields or wrong data types (such as a string where a number is required).

### The Approach
1. **Deterministic Tokenizer & Rule Engine (`docs/js/guardrail_engine.js`):** Splits SQL and code into tokens (words, symbols, strings, numbers) and runs ordered safety rules to compute a risk score (`0` to `100`) and a gate decision (`ALLOW`, `WARN`, `BLOCK`).
2. **Plain-English Explainer:** Breaks SQL or code into clear clauses or statements and explains each part in simple, everyday English.
3. **Strict JSON Schema Contract Validator:** Checks whether an AI JSON response is valid JSON and matches required keys and expected types (`string`, `number`, `boolean`, `object`, `array`).
4. **Structured Audit Report:** Produces a consistent JSON report with rule IDs, severity levels, plain-English fixes, and a one-click download button.

### Engineering Trade-offs
* **Deterministic Rules vs. "LLM-as-a-Judge":** Calling a second AI model as a judge adds latency (often 1 to 3 seconds per check), costs money per request, and can still make mistakes or hallucinate. Deterministic rules run in under 5 milliseconds in the browser at **$0 cost** with repeatable results. The trade-off is that rule engines only catch patterns you define in code—they do not understand deep business meaning the way a human or domain model might.
* **Pure Browser Execution (`docs/`) vs. Backend Server:** Running inside `docs/js/guardrail_engine.js` requires zero servers, zero cloud bills, and zero API keys. The trade-off is that everything runs on the client device, so sensitive production secrets should still be kept out of public demos.
* **Token + Pattern Rules vs. Full Language Parser:** A lightweight tokenizer is fast, dependency-free, and easy to test in plain Node.js (`node --test`), though complex nested SQL or unusual code syntax may trigger warnings rather than deep syntax trees.

---

## System Architecture

### Mermaid Diagram
```mermaid
flowchart LR
    INPUT[User / AI Output\nSQL, Code, or JSON] --> ENGINE[guardrail_engine.js\nTokenizer + Rules + Schema]
    ENGINE --> GATE{Gate Decision\nALLOW / WARN / BLOCK}
    GATE --> EXPLAIN[Plain-English Explainer\nClause-by-Clause Summary]
```

## Repro & Verification Steps

1. **Run the test suite:** Execute `node --test` (or your `node:test` runner script) and confirm all 24 test cases pass with zero external dependencies required.
2. **Decision tier verification:** Test sample inputs across `ALLOW`, `WARN`, and `BLOCK` paths and verify each returns the expected decision, triggered rules, and plain-English explanation.
3. **Schema & contract validation:** Pass both valid and malformed payloads/SQL outputs through the JSON schema contract validator to confirm required fields, types, and constraint violations are caught deterministically.
4. **Report export check:** Generate a report output and inspect the serialized structure/fields to confirm deterministic formatting and complete rule traceability.

## Runbook & Troubleshooting

- **Tokenizer edge cases on SQL/code:** Verify how quotes, escaped characters, identifiers, comments, and whitespace are tokenized so keywords inside strings or comments do not unexpectedly trigger or evade rules.
- **Ambiguous WARN vs. BLOCK thresholds:** Document exact rule weights/severities so contributors understand why a pattern warns rather than blocks, and keep rule evaluation order deterministic.
- **Schema validator drift:** When adding new fields to guardrail findings or reports, update the schema contract and fixture tests together so downstream consumers do not break.
- **Node version mismatch:** Confirm the runtime supports the `node:test` and `node:assert/strict` APIs used in the test suite (Node 18+ / 20+ recommended).
    GATE --> AUDIT[Validated JSON Audit Report\nRule IDs + Risk Score + Fixes]
    AUDIT --> UI[GitHub Pages Web App\ndocs/index.html + app.js]
    UI --> DL[Download JSON Report]
```
