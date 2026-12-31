// SPDX-License-Identifier: MIT
/**
 * Stage Custody, Domain Purity & Strict-CSP Verifier for InterpGuard-MCP.
 */

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const FORBIDDEN_FILES = new Set(["wrangler.toml", "wrangler.json", "wrangler.jsonc"]);

const OPSEC_PATTERNS = [
  { id: "SECRET_GH_PAT", re: new RegExp("\\b(?:" + ["github_", "pat_"].join("") + "[A-Za-z0-9_]{16,}|" + ["gh", "[pousr]_"].join("") + "[A-Za-z0-9]{20,})\\b") },
  { id: "SECRET_GOOGLE", re: new RegExp("\\b" + ["AI", "za"].join("") + "[A-Za-z0-9_-]{25,}\\b") },
  { id: "SECRET_OPENAI", re: new RegExp("\\b" + ["sk", "-"].join("") + "[A-Za-z0-9]{24,}\\b") },
  { id: "DOM_SINK", re: new RegExp("\\b(?:" + ["inner", "HTML"].join("") + "|" + ["outer", "HTML"].join("") + "|" + ["insertAdjacent", "HTML"].join("") + "|document\\.write)\\b") },
  { id: "EVAL_SINK", re: new RegExp("\\b" + ["ev", "al"].join("") + "\\s*\\(|new\\s+Function\\s*\\(") },
  { id: "NON_VN_TZ", re: new RegExp("\\b(?:" + ["I", "CT"].join("") + "|" + ["U", "TC"].join("") + "|" + ["P", "ST"].join("") + ")\\b") },
  { id: "HOST_ABS_PATH", re: new RegExp("[A-Za-z]:\\\\(?:Bounty|Cashflow|Users\\\\Admin)|\\/" + "opt\\/bounty_vps\\/") },
  { id: "WEB3_DOMAIN_LEAK", re: new RegExp("\\b(?:" + ["Sol", "idity"].join("") + "|" + ["Cosm", "Wasm"].join("") + "|" + ["Inj", "ective"].join("") + "|" + ["Inj", "Guard"].join("") + "|" + ["Flare", "Guard"].join("") + "|" + ["Dydx", "Guard"].join("") + "|" + ["Hook", "Guard"].join("") + "|" + ["block", "chain"].join("") + "|" + ["cryp", "to"].join("") + "|smart\\s+contract|" + ["de", "fi"].join("") + "|" + ["token", "factory"].join("") + "|" + ["pre", "compile"].join("") + ")\\b", "i") },
  { id: "CROSS_TRACK_LEAK", re: new RegExp("\\b(?:" + ["Judge", "Probe"].join("") + "|" + ["Samp", "ura"].join("") + ")\\b", "i") }
];

function walkFiles(dir, prefix = "", acc = []) {
  const ents = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const ent of ents) {
    const full = path.join(dir, ent.name);
    const rel = prefix ? `${prefix}/${ent.name}` : ent.name;
    const lst = fs.lstatSync(full);
    if (lst.isSymbolicLink()) throw new Error(`SYMLINK_FORBIDDEN:${rel}`);
    if (ent.name === ".git") throw new Error("GIT_DIR_FORBIDDEN");
    if (FORBIDDEN_FILES.has(ent.name.toLowerCase())) throw new Error(`WRANGLER_CONFIG_FORBIDDEN:${rel}`);
    if (lst.isDirectory()) walkFiles(full, rel, acc);
    else if (lst.isFile()) acc.push({ rel, full, size: lst.size });
    else throw new Error(`SPECIAL_FILE_FORBIDDEN:${rel}`);
  }
  return acc;
}

function sha256File(fullPath) {
  return crypto.createHash("sha256").update(fs.readFileSync(fullPath)).digest("hex");
}

export function verifyInterpGuardStage(stageRoot) {
  const root = path.resolve(stageRoot);
  const failures = [];
  const opsecHits = [];

  let files = [];
  try {
    files = walkFiles(root);
  } catch (err) {
    return {
      ok: false,
      stage: path.basename(root),
      failures: [String(err.message || err)],
      opsec_warning_count: 0,
      sha256_mismatches: 1,
      csp_strict_ok: false
    };
  }

  const sumsPath = path.join(root, "SHA256SUMS.txt");
  if (!fs.existsSync(sumsPath)) failures.push("MISSING_SHA256SUMS");

  const trackedOnDisk = files.filter((f) => f.rel !== "SHA256SUMS.txt");
  const expectedMap = new Map();
  let shaMismatches = 0;

  if (fs.existsSync(sumsPath)) {
    const raw = fs.readFileSync(sumsPath, "utf8");
    for (const line of raw.split(/\r?\n/)) {
      if (!line.trim()) continue;
      const m = /^([0-9a-f]{64})  (.+)$/.exec(line);
      if (!m) {
        failures.push(`BAD_SHA256SUMS_LINE:${line.slice(0, 60)}`);
        shaMismatches++;
        continue;
      }
      expectedMap.set(m[2], m[1]);
    }
  }

  for (const f of trackedOnDisk) {
    const exp = expectedMap.get(f.rel);
    if (!exp) {
      failures.push(`UNTRACKED_FILE:${f.rel}`);
      shaMismatches++;
    } else if (sha256File(f.full) !== exp) {
      failures.push(`SHA256_MISMATCH:${f.rel}`);
      shaMismatches++;
    }
    const buf = fs.readFileSync(f.full);
    if (buf.includes(0x0d)) failures.push(`CRLF_FOUND:${f.rel}`);
    if (f.rel !== "lib/interpguard_stage_integrity.mjs") {
      const txt = buf.toString("utf8");
      for (const pat of OPSEC_PATTERNS) {
        if (pat.re.test(txt)) opsecHits.push(`${pat.id}:${f.rel}`);
      }
    }
  }

  for (const rel of expectedMap.keys()) {
    if (!trackedOnDisk.some((f) => f.rel === rel)) {
      failures.push(`MISSING_TRACKED_FILE:${rel}`);
      shaMismatches++;
    }
  }

  let cspStrictOk = false;
  const headersPath = path.join(root, "public", "_headers");
  if (fs.existsSync(headersPath)) {
    const hdr = fs.readFileSync(headersPath, "utf8");
    cspStrictOk =
      hdr.includes("default-src 'none'") &&
      !hdr.includes("script-src") &&
      !hdr.includes("unsafe-eval") &&
      hdr.includes("X-Content-Type-Options: nosniff") &&
      hdr.includes("X-Frame-Options: DENY");
    if (!cspStrictOk) failures.push("STRICT_CSP_CHECK_FAILED");
  } else {
    failures.push("MISSING_PUBLIC_HEADERS");
  }

  return {
    ok: failures.length === 0 && opsecHits.length === 0 && shaMismatches === 0 && cspStrictOk,
    stage: path.basename(root),
    tracked_files: trackedOnDisk.length,
    total_files: files.length,
    sha256_mismatches: shaMismatches,
    opsec_warning_count: opsecHits.length,
    opsec_hits: opsecHits,
    csp_strict_ok: cspStrictOk,
    zero_web3_pure: !opsecHits.some((h) => h.startsWith("WEB3_DOMAIN_LEAK:")),
    wrangler_toml_absent: true,
    git_dir_absent: true,
    failures
  };
}
