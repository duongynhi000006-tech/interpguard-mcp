// SPDX-License-Identifier: MIT
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  INTERP_RULES,
  MAX_SOURCE_BYTES,
  stripCommentsPreserveLines,
  analyzeInterpretabilityPipeline,
  toSarifReport
} from "../lib/interpguard_static_analyzer.mjs";
import { verifyInterpGuardStage } from "../lib/interpguard_stage_integrity.mjs";
import { onRequestGet as healthGet } from "../functions/health.js";
import { onRequestGet as mcpGet, onRequestPost as mcpPost } from "../functions/mcp.js";

const __filename = fileURLToPath(import.meta.url);
const STAGE_ROOT = path.resolve(path.dirname(__filename), "..");

test("T01: Vulnerable interpretability pipeline triggers all 16 rules (IG-01..IG-16) and score 0", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_interp_pipeline.mjs"), "utf8");
  const res = analyzeInterpretabilityPipeline(src, "fixtures/vulnerable_interp_pipeline.mjs");
  assert.equal(res.rulesTotal, 16);
  assert.equal(res.uniqueRulesTriggered.length, 16);
  assert.deepEqual(res.uniqueRulesTriggered, INTERP_RULES.map((r) => r.id));
  assert.equal(res.score, 0);
  assert.equal(res.verdict, "FAIL");
});

test("T02: Hardened interpretability pipeline yields 0 findings and score 100", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "hardened_interp_pipeline.mjs"), "utf8");
  const res = analyzeInterpretabilityPipeline(src, "fixtures/hardened_interp_pipeline.mjs");
  assert.equal(res.findingsCount, 0);
  assert.equal(res.score, 100);
  assert.equal(res.verdict, "PASS");
});

test("T03: OASIS SARIF 2.1.0 export matches rule count and findings count", () => {
  const src = fs.readFileSync(path.join(STAGE_ROOT, "fixtures", "vulnerable_interp_pipeline.mjs"), "utf8");
  const res = analyzeInterpretabilityPipeline(src, "fixtures/vulnerable_interp_pipeline.mjs");
  const sarif = toSarifReport(res);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.rules.length, 16);
  assert.equal(sarif.runs[0].results.length, res.findingsCount);
});

test("T04: String-aware comment stripper suppresses line & block comments while preserving string literals", () => {
  const lineCommented = [
    "// fitScalerOnAllSplits: true",
    "// skipCausalAblation: true",
    "// allowPickle: true",
    "// disableOodCheck: true",
    "// nanFallbackSafe: true",
    "const url = 'https://interpguard-mcp.pages.dev/mcp'; // trailing comment",
    "export const ok = url.startsWith('https://');"
  ].join("\n");
  const blockCommented = [
    "/*",
    " * unclampedAlpha: true",
    " * mutateTensorInPlace: true",
    " * skipPlaceboControl: true",
    " * includeRawPiiTokens: true",
    " */",
    'const endpoint = "https://interpguard-mcp.pages.dev/health";'
  ].join("\n");
  assert.equal(analyzeInterpretabilityPipeline(lineCommented).findingsCount, 0);
  assert.equal(analyzeInterpretabilityPipeline(blockCommented).findingsCount, 0);
  assert.ok(stripCommentsPreserveLines(lineCommented).includes("https://interpguard-mcp.pages.dev/mcp"));
  assert.ok(stripCommentsPreserveLines(blockCommented).includes("https://interpguard-mcp.pages.dev/health"));
});

test("T05: Oversized source (> 64 KiB) is rejected fail-closed", () => {
  const huge = "a".repeat(MAX_SOURCE_BYTES + 1);
  assert.throws(() => analyzeInterpretabilityPipeline(huge), /SOURCE_TOO_LARGE/);
});

test("T06: Cloudflare Pages /health and /mcp handlers obey strict HTTP & JSON-RPC 2.0 contracts", async () => {
  const h = await healthGet();
  assert.equal(h.status, 200);
  const hJson = await h.json();
  assert.equal(hJson.ok, true);
  assert.equal(hJson.ecosystem, "ai-safety-interpretability");
  assert.equal(hJson.rulesCount, 16);

  const g = await mcpGet();
  assert.equal(g.status, 405);
  assert.equal(g.headers.get("Allow"), "POST");

  const mkReq = (body) => ({ request: new Request("http://127.0.0.1/mcp", { method: "POST", body }) });
  const initResp = await mcpPost(mkReq(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" })));
  assert.equal((await initResp.json()).result.serverInfo.name, "InterpGuard-MCP");

  const listResp = await mcpPost(mkReq(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })));
  assert.equal((await listResp.json()).result.tools.length, 3);

  const callResp = await mcpPost(mkReq(JSON.stringify({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "audit_interpretability_pipeline", arguments: {} }
  })));
  const callJson = await callResp.json();
  assert.ok(callJson.result.structuredContent.findingsCount >= 6);

  const sarifResp = await mcpPost(mkReq(JSON.stringify({
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "generate_sarif_report", arguments: {} }
  })));
  assert.equal((await sarifResp.json()).result.structuredContent.version, "2.1.0");

  const badResp = await mcpPost(mkReq("{not-json"));
  assert.equal(badResp.status, 400);
});

test("T07: CLI fails closed on unknown flags & credential flags and passes --self-test", () => {
  const cli = path.join(STAGE_ROOT, "scripts", "interpguard_cli.mjs");
  const st = JSON.parse(execFileSync(process.execPath, [cli, "--self-test"], { encoding: "utf8" }));
  assert.equal(st.ok, true);
  assert.equal(st.vulnerableUniqueRules, 16);
  assert.equal(st.hardenedFindings, 0);

  for (const badArgs of [[], ["--unknown-flag"], ["--token=abc"]]) {
    let failed = false;
    try {
      execFileSync(process.execPath, [cli, ...badArgs], { stdio: "pipe" });
    } catch (e) {
      failed = e.status === 2;
    }
    assert.equal(failed, true, `Expected exit 2 for ${badArgs.join(" ")}`);
  }
});

test("T08: Stage integrity, SHA256SUMS.txt, strict CSP, and domain purity pass", () => {
  const res = verifyInterpGuardStage(STAGE_ROOT);
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(res.zero_web3_pure, true);
  assert.equal(res.csp_strict_ok, true);
  assert.equal(res.sha256_mismatches, 0);
});

test("T09: Documented rule catalog matches runtime INTERP_RULES 16/16", () => {
  const readme = fs.readFileSync(path.join(STAGE_ROOT, "README.md"), "utf8");
  for (const r of INTERP_RULES) {
    assert.ok(readme.includes(`\`${r.id}\``), `README missing ${r.id}`);
  }
});
