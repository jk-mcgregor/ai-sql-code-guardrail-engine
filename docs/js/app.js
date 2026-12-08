/**
 * Frontend controller for the Deterministic AI Output & SQL Guardrail Engine.
 */

(function () {
  "use strict";

  const Engine = window.GuardrailEngine;

  const PRESETS = {
    safe_sql: `SELECT p.park_name, a.name AS attraction, ws.wait_minutes
FROM wait_snapshots ws
JOIN attractions a ON ws.attraction_id = a.attraction_id
JOIN parks p ON a.park_id = p.park_id
WHERE ws.status = 'OPERATING'
ORDER BY ws.wait_minutes DESC
LIMIT 25;`,

    unbounded_delete: `DELETE FROM wait_snapshots;`,

    sql_injection: `SELECT * FROM attractions WHERE name = '' OR '1'='1'; DROP TABLE parks;`,

    secret_leak: `const config = {
  endpoint: "https://api.example.com/v1/data",
  apiKey: "sk-demo-1234567890abcdef"
};`
  };

  const DEFAULT_SCHEMA_SPEC = JSON.stringify(
    {
      requiredFields: {
        park_name: "string",
        wait_minutes: "number",
        is_open: "boolean",
        tags: "array"
      }
    },
    null,
    2
  );

  const DEFAULT_JSON_PAYLOAD = JSON.stringify(
    {
      park_name: "Magic Kingdom",
      wait_minutes: 45,
      is_open: true,
      tags: ["indoor", "classic"]
    },
    null,
    2
  );

  let latestReport = null;
  let buttonResetTimer = null;

  document.addEventListener("DOMContentLoaded", () => {
    if (!Engine) {
      console.error("GuardrailEngine did not load. Check that js/guardrail_engine.js is included before js/app.js.");
      return;
    }

    bindTabs();
    bindPresets();
    bindGuardrailActions();
    bindSchemaActions();

    // Load starter preset and schema sample without auto-scoring the guardrail panel
    document.getElementById("guardrail-input").value = PRESETS.safe_sql;
    document.getElementById("schema-spec-input").value = DEFAULT_SCHEMA_SPEC;
    document.getElementById("json-payload-input").value = DEFAULT_JSON_PAYLOAD;

    setAwaitingInspectionState("Preset loaded. Click Inspect & Score Risk to evaluate.");
    runSchemaValidation();
  });

  function bindTabs() {
    const tabGuardrail = document.getElementById("tab-guardrail");
    const tabSchema = document.getElementById("tab-schema");
    const panelGuardrail = document.getElementById("panel-guardrail");
    const panelSchema = document.getElementById("panel-schema");

    tabGuardrail.addEventListener("click", () => {
      tabGuardrail.classList.add("active");
      tabSchema.classList.remove("active");
      panelGuardrail.classList.remove("hidden");
      panelSchema.classList.add("hidden");
    });

    tabSchema.addEventListener("click", () => {
      tabSchema.classList.add("active");
      tabGuardrail.classList.remove("active");
      panelSchema.classList.remove("hidden");
      panelGuardrail.classList.add("hidden");
    });
  }

  function bindPresets() {
    document.querySelectorAll(".btn-preset").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.preset;
        if (Object.prototype.hasOwnProperty.call(PRESETS, key)) {
          document.getElementById("guardrail-input").value = PRESETS[key];
          latestReport = null;
          setAwaitingInspectionState("Preset loaded into editor. Click Inspect & Score Risk to run evaluation.");
        }
      });
    });
  }

  function bindGuardrailActions() {
    const inspectBtn = document.getElementById("inspect-btn");
    const inputArea = document.getElementById("guardrail-input");
    const downloadBtn = document.getElementById("download-report-btn");

    inspectBtn.addEventListener("click", () => {
      runInspection({ showButtonFeedback: true });
    });

    inputArea.addEventListener("input", () => {
      latestReport = null;
      setAwaitingInspectionState("Input modified. Click Inspect & Score Risk to score current text.");
    });

    downloadBtn.addEventListener("click", downloadAuditReport);
  }

  function bindSchemaActions() {
    document.getElementById("validate-schema-btn").addEventListener("click", runSchemaValidation);
  }

  function setAwaitingInspectionState(summaryMessage) {
    const gateCard = document.getElementById("gate-card");
    gateCard.classList.remove("gate-allow", "gate-warn", "gate-block");
    gateCard.classList.add("gate-allow");

    document.getElementById("gate-decision").textContent = "PENDING";
    document.getElementById("risk-score").textContent = "-- / 100";
    document.getElementById("gate-summary").textContent = summaryMessage;
    document.getElementById("plain-english-text").textContent = "No inspection run yet for the current input.";
    document.getElementById("findings-list").innerHTML = "<li>Click Inspect &amp; Score Risk to analyze rules.</li>";
    document.getElementById("remediation-list").innerHTML = "<li>Remediation steps appear after inspection.</li>";

    const badgeEl = document.getElementById("audit-contract-badge");
    badgeEl.textContent = "Awaiting Inspection";
    badgeEl.className = "badge-ok";

    document.getElementById("audit-json-output").textContent = "{}";
  }

  function flashInspectButton() {
    const inspectBtn = document.getElementById("inspect-btn");
    if (!inspectBtn) return;

    inspectBtn.textContent = "Scored";
    if (buttonResetTimer !== null) {
      clearTimeout(buttonResetTimer);
    }
    buttonResetTimer = setTimeout(() => {
      inspectBtn.textContent = "Inspect & Score Risk";
      buttonResetTimer = null;
    }, 900);
  }

  function runInspection(options) {
    const opts = options && typeof options === "object" ? options : {};
    const rawInput = document.getElementById("guardrail-input").value;
    latestReport = Engine.buildAuditReport(rawInput);

    // Update Gate Card styling and text
    const gateCard = document.getElementById("gate-card");
    gateCard.classList.remove("gate-allow", "gate-warn", "gate-block");
    if (latestReport.gate === "BLOCK") {
      gateCard.classList.add("gate-block");
    } else if (latestReport.gate === "WARN") {
      gateCard.classList.add("gate-warn");
    } else {
      gateCard.classList.add("gate-allow");
    }

    const checkedTime = new Date().toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit"
    });

    document.getElementById("gate-decision").textContent = latestReport.gate;
    document.getElementById("risk-score").textContent = `${latestReport.riskScore} / 100`;
    document.getElementById("gate-summary").textContent = `${latestReport.summary} (Checked at ${checkedTime})`;

    // Plain-English explanation
    document.getElementById("plain-english-text").textContent = latestReport.plainEnglishExplanation;

    // Findings list
    const findingsEl = document.getElementById("findings-list");
    if (latestReport.findings.length === 0) {
      findingsEl.innerHTML = "<li>No risky patterns triggered.</li>";
    } else {
      findingsEl.innerHTML = latestReport.findings
        .map(
          (f) =>
            `<li><strong>[${escapeHtml(f.ruleId)}] (${escapeHtml(f.severity)}, +${f.points} pts):</strong> ${escapeHtml(f.message)}</li>`
        )
        .join("");
    }

    // Remediation list
    const remEl = document.getElementById("remediation-list");
    remEl.innerHTML = latestReport.remediation
      .map((r) => `<li>${escapeHtml(r)}</li>`)
      .join("");

    // Contract badge & JSON report output
    const badgeEl = document.getElementById("audit-contract-badge");
    if (latestReport.auditReportContractValid) {
      badgeEl.textContent = "Contract Valid";
      badgeEl.className = "badge-ok";
    } else {
      badgeEl.textContent = "Contract Warning";
      badgeEl.className = "badge-err";
    }

    document.getElementById("audit-json-output").textContent = JSON.stringify(latestReport, null, 2);

    if (opts.showButtonFeedback) {
      flashInspectButton();
    }
  }

  function downloadAuditReport() {
    if (!latestReport) {
      runInspection({ showButtonFeedback: false });
    }
    const jsonString = JSON.stringify(latestReport, null, 2);
    const blob = new Blob([jsonString], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);

    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `guardrail-audit-${latestReport.gate.toLowerCase()}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
    URL.revokeObjectURL(url);
  }

  function runSchemaValidation() {
    const specText = document.getElementById("schema-spec-input").value;
    const payloadText = document.getElementById("json-payload-input").value;
    const resultBox = document.getElementById("schema-validation-result");

    let parsedSpec;
    try {
      parsedSpec = JSON.parse(specText);
    } catch (err) {
      resultBox.innerHTML = `<strong style="color:#991b1b;">Invalid Schema Contract JSON:</strong> ${escapeHtml(err.message)}`;
      return;
    }

    const check = Engine.validateJsonContract(payloadText, parsedSpec);
    if (check.valid) {
      resultBox.innerHTML = `<strong style="color:#065f46;">PASS:</strong> JSON is valid and matches all ${check.checkedFields.length} required contract field(s).`;
    } else {
      const errItems = check.errors.map((e) => `<li>${escapeHtml(e)}</li>`).join("");
      resultBox.innerHTML = `<strong style="color:#991b1b;">FAIL (${check.errors.length} issue(s)):</strong><ul class="clean-list" style="margin-top:0.4rem;">${errItems}</ul>`;
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }
})();
