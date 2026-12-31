#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * InterpGuard-MCP CLI (v1.0.0)
 * Commands:
 *   --version        Print version & ecosystem metadata
 *   --list-rules     Print all 16 Mechanistic Interpretability rules (IG-01..IG-16)
 *   --self-test      Audit vulnerable + hardened interp pipelines (16/16 + 0 FP)
 *   --verify-stage   Verify SHA256SUMS.txt custody, strict CSP, and domain purity
 *   --audit <file>   Audit an interpretability pipeline file [--format json|sarif]
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ANALYZER_VERSION,
  ECOSYSTEM_ID,
  INTERP_RULES,
  analyzeInterpretabilityPipeline,
  toSarifReport
} from "../lib/interpguard_static_analyzer.mjs";
import { verifyInterpGuardStage } from "../lib/interpguard_stage_integrity.mjs";

const __filename = fileURLToPath(import.meta.url);
const STAGE_ROOT = path.resolve(path.dirname(__filename), "..");

const FORBIDDEN_FLAGS = new Set([
  "--token",
  "--pat",
  "--api-key",
  "--secret",
  "--password",
  "--auth"
]);

function fail(msg, code = 2) {
  console.error(JSON.stringify({ ok: false, error: msg }));
  process.exit(code);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    fail("NO_COMMAND_GIVEN: use --version | --list-rules | --self-test | --verify-stage | --audit <file>", 2);
  }

  let mode = "";
  let auditFile = "";
  let format = "json";

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const flagName = a.includes("=") ? a.slice(0, a.indexOf("=")) : a;
    if (FORBIDDEN_FLAGS.has(flagName)) fail(`FORBIDDEN_CREDENTIAL_FLAG:${flagName}`, 2);
    if (a === "--version" || a === "--list-rules" || a === "--self-test" || a === "--verify-stage") {
      if (mode) fail(`CONFLICTING_MODES:${mode},${a}`, 2);
      mode = a;
    } else if (a === "--audit") {
      if (mode) fail(`CONFLICTING_MODES:${mode},${a}`, 2);
      mode = a;
      auditFile = args[++i] || "";
      if (!auditFile) fail("MISSING_AUDIT_FILE", 2);
    } else if (a === "--format") {
      format = args[++i] || "";
      if (format !== "json" && format !== "sarif") fail(`UNSUPPORTED_FORMAT:${format}`, 2);
    } else {
      fail(`UNKNOWN_FLAG:${a}`, 2);
    }
  }

  if (mode === "--version") {
    console.log(JSON.stringify({
      ok: true,
      tool: "InterpGuard-MCP",
      version: ANALYZER_VERSION,
      ecosystem: ECOSYSTEM_ID,
      rulesCount: INTERP_RULES.length
    }, null, 2));
    return;
  }

  if (mode === "--list-rules") {
    console.log(JSON.stringify({
      ok: true,
      tool: "InterpGuard-MCP",
      version: ANALYZER_VERSION,
      rulesCount: INTERP_RULES.length,
      rules: INTERP_RULES
    }, null, 2));
    return;
  }

  if (mode === "--verify-stage") {
    const res = verifyInterpGuardStage(STAGE_ROOT);
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 1);
  }

  if (mode === "--self-test") {
    const vulnPath = path.join(STAGE_ROOT, "fixtures", "vulnerable_interp_pipeline.mjs");
    const hardPath = path.join(STAGE_ROOT, "fixtures", "hardened_interp_pipeline.mjs");
    const vulnRes = analyzeInterpretabilityPipeline(fs.readFileSync(vulnPath, "utf8"), "fixtures/vulnerable_interp_pipeline.mjs");
    const hardRes = analyzeInterpretabilityPipeline(fs.readFileSync(hardPath, "utf8"), "fixtures/hardened_interp_pipeline.mjs");
    const sarif = toSarifReport(vulnRes);
    const ok =
      vulnRes.uniqueRulesTriggered.length === INTERP_RULES.length &&
      hardRes.findingsCount === 0 &&
      hardRes.score === 100 &&
      sarif.version === "2.1.0" &&
      sarif.runs[0].results.length === vulnRes.findingsCount;
    console.log(JSON.stringify({
      ok,
      tool: "InterpGuard-MCP",
      version: ANALYZER_VERSION,
      rulesTotal: INTERP_RULES.length,
      vulnerableFindings: vulnRes.findingsCount,
      vulnerableUniqueRules: vulnRes.uniqueRulesTriggered.length,
      vulnerableScore: vulnRes.score,
      hardenedFindings: hardRes.findingsCount,
      hardenedScore: hardRes.score,
      sarifVersion: sarif.version,
      sarifResults: sarif.runs[0].results.length
    }, null, 2));
    process.exit(ok ? 0 : 1);
  }

  if (mode === "--audit") {
    if (!fs.existsSync(auditFile)) fail(`FILE_NOT_FOUND:${auditFile}`, 2);
    const source = fs.readFileSync(auditFile, "utf8");
    const audit = analyzeInterpretabilityPipeline(source, path.basename(auditFile));
    const output = format === "sarif" ? toSarifReport(audit) : audit;
    console.log(JSON.stringify(output, null, 2));
    return;
  }

  fail("UNREACHABLE_MODE", 2);
}

main();
