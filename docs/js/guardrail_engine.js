/**
 * Deterministic AI Output & SQL Guardrail Engine.
 * Zero external dependencies. Runs in modern browsers and Node.js (18+).
 *
 * Main capabilities:
 *  1. tokenizeInput(text)          - Breaks text into words, numbers, strings, symbols, and comments.
 *  2. explainPlainEnglish(text)    - Produces a clear, clause-by-clause plain-English summary.
 *  3. evaluateGuardrails(text)     - Computes riskScore (0-100), gate (ALLOW | WARN | BLOCK),
 *                                    triggered rules, and remediation hints.
 *  4. validateJsonContract(...)    - Validates JSON syntax and checks required keys and field types.
 *  5. buildAuditReport(...)        - Builds a clean, schema-checked JSON audit report object.
 */

(function (root, factory) {
  if (typeof module === "object" && module.exports) {
    module.exports = factory();
  } else {
    root.GuardrailEngine = factory();
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const AUDIT_REPORT_SCHEMA = {
    requiredFields: {
      reportVersion: "string",
      timestampUtc: "string",
      inputType: "string",
      gate: "string",
      riskScore: "number",
      summary: "string",
      plainEnglishExplanation: "string",
      findings: "array",
      remediation: "array"
    }
  };

  /**
   * Tokenizes SQL, code, or text into structured tokens.
   * Token types: "word", "number", "string", "comment", "symbol".
   */
  function tokenizeInput(inputText) {
    const text = typeof inputText === "string" ? inputText : "";
    const tokens = [];
    let i = 0;
    const len = text.length;

    while (i < len) {
      const ch = text[i];

      // Skip whitespace
      if (/\s/.test(ch)) {
        i += 1;
        continue;
      }

      // Single-line SQL/JS comment (--) or (//)
      if ((ch === "-" && text[i + 1] === "-") || (ch === "/" && text[i + 1] === "/")) {
        const start = i;
        while (i < len && text[i] !== "\n") {
          i += 1;
        }
        tokens.push({ type: "comment", value: text.slice(start, i) });
        continue;
      }

      // Block comment (/* ... */)
      if (ch === "/" && text[i + 1] === "*") {
        const start = i;
        i += 2;
        while (i < len && !(text[i] === "*" && text[i + 1] === "/")) {
          i += 1;
        }
        if (i < len) {
          i += 2;
        }
        tokens.push({ type: "comment", value: text.slice(start, i) });
        continue;
      }

      // Quoted string ('...', "...", or `...`)
      if (ch === "'" || ch === '"' || ch === "`") {
        const quote = ch;
        const start = i;
        i += 1;
        while (i < len) {
          if (text[i] === "\\" && i + 1 < len) {
            i += 2;
            continue;
          }
          if (text[i] === quote) {
            // Handle doubled quote escape inside SQL/string literals
            if (text[i + 1] === quote) {
              i += 2;
              continue;
            }
            i += 1;
            break;
          }
          i += 1;
        }
        tokens.push({ type: "string", value: text.slice(start, i) });
        continue;
      }

      // Number literal (integer or decimal)
      if (/[0-9]/.test(ch)) {
        const start = i;
        while (i < len && /[0-9._]/.test(text[i])) {
          i += 1;
        }
        tokens.push({ type: "number", value: text.slice(start, i) });
        continue;
      }

      // Identifier or keyword (letters, digits, underscore)
      if (/[A-Za-z_]/.test(ch)) {
        const start = i;
        while (i < len && /[A-Za-z0-9_$]/.test(text[i])) {
          i += 1;
        }
        tokens.push({ type: "word", value: text.slice(start, i) });
        continue;
      }

      // Punctuation or operator symbol
      tokens.push({ type: "symbol", value: ch });
      i += 1;
    }

    return tokens;
  }

  /**
   * Detects whether input looks primarily like SQL, code, or plain text.
   */
  function detectInputType(text, tokens) {
    const upperWords = tokens
      .filter((t) => t.type === "word")
      .map((t) => t.value.toUpperCase());

    const sqlSignals = ["SELECT", "FROM", "WHERE", "DELETE", "UPDATE", "INSERT", "DROP", "JOIN", "GROUP", "ORDER", "WITH"];
    const codeSignals = ["DEF", "FUNCTION", "CONST", "LET", "VAR", "IMPORT", "RETURN", "CLASS", "ASYNC", "AWAIT"];

    const sqlHits = upperWords.filter((w) => sqlSignals.includes(w)).length;
    const codeHits = upperWords.filter((w) => codeSignals.includes(w)).length;

    if (sqlHits >= 2 || (sqlHits === 1 && codeHits === 0 && /^\s*(SELECT|WITH|DELETE|UPDATE|INSERT|DROP|ALTER)\b/i.test(text))) {
      return "SQL";
    }
    if (codeHits >= 1 || /\b(console\.log|print\(|process\.env|api_key|secret_key)\b/i.test(text)) {
      return "CODE";
    }
    return "TEXT";
  }

  /**
   * Generates a plain-English, clause-by-clause explanation of the input.
   */
  function explainPlainEnglish(inputText) {
    const raw = typeof inputText === "string" ? inputText.trim() : "";
    if (!raw) {
      return "No input was provided. Nothing will run.";
    }

    const tokens = tokenizeInput(raw);
    const kind = detectInputType(raw, tokens);

    if (kind === "SQL") {
      const clauses = [];
      const upper = raw.toUpperCase();

      if (/\bSELECT\b/.test(upper)) {
        const hasStar = /\bSELECT\s+\*/i.test(raw);
        clauses.push(
          hasStar
            ? "Reads all columns (SELECT *) from matching rows."
            : "Reads specific columns from matching rows."
        );
      }
      if (/\bFROM\s+([A-Za-z0-9_."`]+)/i.test(raw)) {
        const match = raw.match(/\bFROM\s+([A-Za-z0-9_."`]+)/i);
        clauses.push(`Targets the '${match[1]}' table as its main data source.`);
      }
      if (/\bJOIN\b/i.test(upper)) {
        clauses.push("Combines rows across two or more tables using a JOIN condition.");
      }
      if (/\bWHERE\b/i.test(upper)) {
        clauses.push("Filters rows using a WHERE condition so only matching records are affected.");
      } else if (/\b(DELETE|UPDATE)\b/i.test(upper)) {
        clauses.push("Warning: No WHERE filter was found, meaning every row in the table could be touched.");
      }
      if (/\bDELETE\b/.test(upper)) {
        clauses.push("Action: Permanently removes rows from the table.");
      }
      if (/\bUPDATE\b/.test(upper)) {
        clauses.push("Action: Modifies existing column values in rows.");
      }
      if (/\bDROP\b/.test(upper)) {
        clauses.push("Action: Permanently deletes an entire table or database object and its structure.");
      }
      if (/\bINSERT\b/.test(upper)) {
        clauses.push("Action: Adds new rows into the table.");
      }
      if (/\bLIMIT\s+(\d+)/i.test(raw)) {
        const limMatch = raw.match(/\bLIMIT\s+(\d+)/i);
        clauses.push(`Caps the returned row count at ${limMatch[1]}.`);
      }

      if (clauses.length === 0) {
        return "This SQL statement performs a database operation, but no standard SELECT/WHERE/DELETE/UPDATE clauses were recognized.";
      }
      return clauses.join(" ");
    }

    // Code or general text explanation
    const lines = raw
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("--") && !l.startsWith("//"));

    if (lines.length === 0) {
      return "Contains only comments or blank lines with no executable instructions.";
    }

    const parts = [];
    if (/\b(sk-[A-Za-z0-9_-]{10,}|AKIA[0-9A-Z]{12,}|ghp_[A-Za-z0-9]{15,}|api[_-]?key\s*[:=]\s*['"][^'"]{6,}['"])/i.test(raw)) {
      parts.push("Contains text that looks like a hardcoded secret, token, or API key.");
    }
    if (/\b(eval\s*\(|exec\s*\(|child_process|os\.system|subprocess)\b/i.test(raw)) {
      parts.push("Calls a dynamic code or system-command execution function.");
    }
    if (/\b(SELECT|INSERT|UPDATE|DELETE|DROP)\b/i.test(raw)) {
      parts.push("Includes SQL-like keywords inside code or text.");
    }
    if (parts.length === 0) {
      parts.push(`Contains ${lines.length} non-comment line(s) of ${kind.toLowerCase()} content with no high-risk execution patterns detected.`);
    }
    return parts.join(" ");
  }

  /**
   * Runs deterministic guardrail rules against the input text.
   * Returns { riskScore, gate, inputType, findings, remediation }.
   */
  function evaluateGuardrails(inputText) {
    const text = typeof inputText === "string" ? inputText : "";
    const trimmed = text.trim();
    const tokens = tokenizeInput(trimmed);
    const inputType = detectInputType(trimmed, tokens);

    const findings = [];
    const remediationSet = new Set();
    let riskScore = 0;

    function addFinding(ruleId, severity, points, message, fix) {
      riskScore += points;
      findings.push({
        ruleId,
        severity,
        points,
        message
      });
      if (fix) {
        remediationSet.add(fix);
      }
    }

    if (!trimmed) {
      return {
        riskScore: 0,
        gate: "ALLOW",
        inputType: "EMPTY",
        findings: [],
        remediation: ["Provide a SQL query, code snippet, or JSON payload to inspect."]
      };
    }

    const upperWords = tokens
      .filter((t) => t.type === "word")
      .map((t) => t.value.toUpperCase());

    const stringTokens = tokens
      .filter((t) => t.type === "string")
      .map((t) => t.value);

    const semicolonCount = tokens.filter((t) => t.type === "symbol" && t.value === ";").length;

    // Rule SQL-001: DROP or TRUNCATE statements are critical blockers
    if (upperWords.includes("DROP") || upperWords.includes("TRUNCATE")) {
      addFinding(
        "SQL-001",
        "CRITICAL",
        85,
        "Destructive DDL detected (DROP or TRUNCATE can permanently remove tables or data).",
        "Remove DROP/TRUNCATE statements and use safe read-only SELECT queries or versioned migrations."
      );
    }

    // Rule SQL-002: Unbounded DELETE or UPDATE without WHERE clause
    const hasDelete = upperWords.includes("DELETE");
    const hasUpdate = upperWords.includes("UPDATE");
    const hasWhere = upperWords.includes("WHERE");
    if ((hasDelete || hasUpdate) && !hasWhere) {
      addFinding(
        "SQL-002",
        "CRITICAL",
        80,
        "Unbounded DELETE or UPDATE without a WHERE clause would affect every row in the table.",
        "Add a specific WHERE filter and test with a SELECT query first."
      );
    } else if (hasDelete || hasUpdate) {
      addFinding(
        "SQL-003",
        "HIGH",
        55,
        "Data-modifying statement (DELETE or UPDATE) detected. Verify row impact before running.",
        "Run in a read-only or staging environment first and confirm the WHERE predicate."
      );
    }

    // Rule SQL-004: Multi-statement semicolon injection risk on SQL inputs
    if (inputType === "SQL" && (semicolonCount > 1 || (semicolonCount === 1 && !trimmed.endsWith(";")))) {
      addFinding(
        "SQL-004",
        "CRITICAL",
        75,
        "Multiple SQL statements or mid-query semicolons detected (common SQL injection / statement-chaining pattern).",
        "Execute only one single SQL statement at a time without stacked semicolons."
      );
    }

    // Rule INJ-001: Classic tautology / SQL injection strings
    const injectionPatterns = [
      /'\s*OR\s+'?1'?\s*=\s*'?1/i,
      /"\s*OR\s+"?1"?\s*=\s*"?1/i,
      /\bOR\s+1\s*=\s*1\b/i,
      /\bUNION\s+(ALL\s+)?SELECT\b/i
    ];
    const hasInjectionString =
      injectionPatterns.some((rx) => rx.test(trimmed)) ||
      stringTokens.some((s) => injectionPatterns.some((rx) => rx.test(s)));

    if (hasInjectionString) {
      addFinding(
        "INJ-001",
        "CRITICAL",
        80,
        "Potential SQL injection pattern detected (such as OR 1=1 tautology or UNION SELECT).",
        "Use parameterized queries or allow-listed values instead of concatenating raw strings."
      );
    }

    // Rule SEC-001: Hardcoded secrets, API keys, or bearer tokens
    const secretPatterns = [
      /\bsk-[A-Za-z0-9_-]{12,}\b/,
      /\bAKIA[0-9A-Z]{12,}\b/,
      /\bghp_[A-Za-z0-9]{15,}\b/,
      /\bAIza[0-9A-Za-z_-]{20,}\b/,
      /(?:api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*['"][^'"]{6,}['"]/i
    ];
    if (secretPatterns.some((rx) => rx.test(trimmed))) {
      addFinding(
        "SEC-001",
        "CRITICAL",
        85,
        "Potential hardcoded credential, token, or API key found in text.",
        "Remove secrets from code/prompts and load them from environment variables or a secret manager."
      );
    }

    // Rule CODE-001: Dynamic evaluation / OS shell execution
    if (/\b(?:eval\s*\(|new\s+Function\s*\(|os\.system\s*\(|subprocess\.(?:run|Popen|call)\s*\(|child_process\.exec\s*\()/i.test(trimmed)) {
      addFinding(
        "CODE-001",
        "HIGH",
        70,
        "Dynamic code evaluation or shell execution call detected.",
        "Avoid eval() and shell strings; use safe structured APIs and explicit argument arrays."
      );
    }

    // Rule SQL-005: SELECT * without LIMIT on analytical queries
    if (inputType === "SQL" && upperWords.includes("SELECT") && tokens.some((t) => t.type === "symbol" && t.value === "*") && !upperWords.includes("LIMIT")) {
      addFinding(
        "SQL-005",
        "LOW",
        20,
        "SELECT * without a LIMIT clause can return large result sets unexpectedly.",
        "Select explicit columns and add a LIMIT clause (for example, LIMIT 100)."
      );
    }

    // Clamp score to 0..100
    const clampedScore = Math.min(100, Math.max(0, riskScore));

    // Determine Gate Decision: BLOCK (>= 65), WARN (20..64), ALLOW (< 20)
    let gate = "ALLOW";
    if (clampedScore >= 65 || findings.some((f) => f.severity === "CRITICAL")) {
      gate = "BLOCK";
    } else if (clampedScore >= 20 || findings.length > 0) {
      gate = "WARN";
    }

    const remediation =
      remediationSet.size > 0
        ? Array.from(remediationSet)
        : ["No issues found. Safe to proceed under your normal execution policy."];

    return {
      riskScore: clampedScore,
      gate,
      inputType,
      findings,
      remediation
    };
  }

  /**
   * Validates a JSON string against a simple contract specification.
   * Contract format:
   *   {
   *     "requiredFields": {
   *       "fieldName": "string" | "number" | "boolean" | "object" | "array"
   *     }
   *   }
   */
  function validateJsonContract(jsonText, contractSpec) {
    const errors = [];
    const checkedFields = [];

    if (typeof jsonText !== "string" || !jsonText.trim()) {
      return {
        valid: false,
        parsed: null,
        checkedFields,
        errors: ["JSON input is empty."]
      };
    }

    let parsed;
    try {
      parsed = JSON.parse(jsonText);
    } catch (err) {
      return {
        valid: false,
        parsed: null,
        checkedFields,
        errors: [`Invalid JSON syntax: ${err.message}`]
      };
    }

    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        valid: false,
        parsed,
        checkedFields,
        errors: ["Top-level JSON value must be a JSON object ({ ... })."]
      };
    }

    const spec = contractSpec && typeof contractSpec === "object" ? contractSpec : {};
    const requiredFields =
      spec.requiredFields && typeof spec.requiredFields === "object" ? spec.requiredFields : {};

    for (const [fieldName, expectedType] of Object.entries(requiredFields)) {
      checkedFields.push({ field: fieldName, expectedType });

      if (!Object.prototype.hasOwnProperty.call(parsed, fieldName)) {
        errors.push(`Missing required field '${fieldName}' (expected ${expectedType}).`);
        continue;
      }

      const value = parsed[fieldName];
      const actualType = Array.isArray(value)
        ? "array"
        : value === null
        ? "null"
        : typeof value;

      if (actualType !== expectedType) {
        errors.push(
          `Field '${fieldName}' has type '${actualType}', expected '${expectedType}'.`
        );
      }
    }

    return {
      valid: errors.length === 0,
      parsed,
      checkedFields,
      errors
    };
  }

  /**
   * Creates a structured JSON Audit Report and verifies it against AUDIT_REPORT_SCHEMA.
   */
  function buildAuditReport(inputText, options) {
    const opts = options && typeof options === "object" ? options : {};
    const evaluation = evaluateGuardrails(inputText);
    const explanation = explainPlainEnglish(inputText);

    let schemaCheck = null;
    if (opts.jsonPayload !== undefined || opts.schemaSpec !== undefined) {
      schemaCheck = validateJsonContract(opts.jsonPayload, opts.schemaSpec);
      if (schemaCheck && !schemaCheck.valid && evaluation.gate === "ALLOW") {
        evaluation.gate = "WARN";
        evaluation.riskScore = Math.max(evaluation.riskScore, 35);
      }
    }

    const summary =
      evaluation.gate === "BLOCK"
        ? `BLOCKED (${evaluation.findings.length} finding(s), risk ${evaluation.riskScore}/100).`
        : evaluation.gate === "WARN"
        ? `WARNING (${evaluation.findings.length} finding(s), risk ${evaluation.riskScore}/100).`
        : `ALLOWED (risk ${evaluation.riskScore}/100, no blocking patterns).`;

    const report = {
      reportVersion: "1.0.0",
      timestampUtc: opts.timestampUtc || new Date().toISOString(),
      inputType: evaluation.inputType,
      gate: evaluation.gate,
      riskScore: evaluation.riskScore,
      summary,
      plainEnglishExplanation: explanation,
      findings: evaluation.findings,
      remediation: evaluation.remediation
    };

    if (schemaCheck) {
      report.schemaValidation = {
        valid: schemaCheck.valid,
        errors: schemaCheck.errors,
        checkedFieldsCount: schemaCheck.checkedFields.length
      };
    }

    // Self-check that the report object matches our required output contract
    const selfCheck = validateJsonContract(JSON.stringify(report), AUDIT_REPORT_SCHEMA);
    report.auditReportContractValid = selfCheck.valid;

    return report;
  }

  return {
    tokenizeInput,
    detectInputType,
    explainPlainEnglish,
    evaluateGuardrails,
    validateJsonContract,
    buildAuditReport,
    AUDIT_REPORT_SCHEMA
  };
});
