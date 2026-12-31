// SPDX-License-Identifier: MIT
/**
 * InterpGuard-MCP Deterministic Mechanistic Interpretability & Probe Verification Engine (v1.0.0)
 * 16 deterministic rules (IG-01..IG-16) auditing activation probes, sparse autoencoders (SAEs),
 * causal scrubbing/patching pipelines, steering vectors, and white-box safety monitors.
 *
 * Zero dependencies. Zero network calls. String-aware comment stripping before ALL rules.
 */

export const ANALYZER_VERSION = "1.0.0";
export const ECOSYSTEM_ID = "ai-safety-interpretability";
export const MAX_SOURCE_BYTES = 65536;

export const SEVERITY_WEIGHT = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3
};

export const INTERP_RULES = [
  {
    id: "IG-01",
    name: "Train-Test Activation Leakage in Linear or Non-Linear Probe Fitting",
    severity: "critical",
    category: "probe-validity",
    cwe: "CWE-200",
    description: "Fitting probe scalers, PCA projections, or linear classifiers on combined splits (`fitScalerOnAllSplits: true`, `includeTestInProbeFit: true`, `leakEvalActivations`) inflates safety-detector AUROC and hides deployment failure.",
    remediation: "Fit every activation scaler, whitening transform, and probe head strictly inside the training fold (`strictTrainFoldOnly: true`) with entity-disjoint holdouts."
  },
  {
    id: "IG-02",
    name: "Unverified Causal Faithfulness (Correlational Probe Promoted Without Ablation)",
    severity: "critical",
    category: "causal-faithfulness",
    cwe: "CWE-345",
    description: "Deploying or reporting a deception/refusal probe via `promoteSafetyProbe` or `certifyCircuit` with `skipCausalAblation: true` or without `causalPatchingCheck` risks relying on spurious surface correlates.",
    remediation: "Verify every safety-relevant direction with directional ablation or activation patching (`causalPatchingCheck`) and report causal effect sizes."
  },
  {
    id: "IG-03",
    name: "Gradient-Obfuscation or Untested Adversarial Evasion Against White-Box Probe",
    severity: "critical",
    category: "adversarial-robustness",
    cwe: "CWE-693",
    description: "Deploying white-box probes (`deployActivationMonitor`) with `skipAdaptiveAttackEval: true` or `allowProbeGradientBypass: true` leaves monitors brittle to prompt-level or latent-space evasion.",
    remediation: "Stress-test every monitor against adaptive white-box and red-team prompt attacks (`adaptiveAttackEval`) before relying on it for risk reduction."
  },
  {
    id: "IG-04",
    name: "Sparse Autoencoder (SAE) Dead-Latent Collapse or Unchecked Reconstruction Loss",
    severity: "high",
    category: "sae-fidelity",
    cwe: "CWE-682",
    description: "Training or loading an SAE (`trainSparseAutoencoder`, `loadSaeCheckpoint`) with `ignoreDeadLatents: true`, `skipCeLossDelta: true`, or without `maxDeadFeaturePct` masks broken feature dictionaries.",
    remediation: "Enforce explicit `maxDeadFeaturePct` and cross-entropy loss recovered (`ceLossRecoveredMin`) gates before accepting any SAE checkpoint."
  },
  {
    id: "IG-05",
    name: "Unbounded Activation Steering Coefficient Destroying Capability or Safety",
    severity: "critical",
    category: "steering-safety",
    cwe: "CWE-20",
    description: "Applying `applySteeringVector` or `injectResidualDelta` with `unclampedAlpha: true` or without `maxSteeringNorm` permits off-manifold residual corruption and unpredictable safety regressions.",
    remediation: "Clamp steering multipliers via explicit `maxSteeringNorm` and verify downstream capability and refusal invariants after every intervention."
  },
  {
    id: "IG-06",
    name: "Unsafe Pickle or Untrusted Checkpoint Deserialization in Interpretability Pipeline",
    severity: "critical",
    category: "supply-chain-safety",
    cwe: "CWE-502",
    description: "Loading SAE weights, activation caches, or probe checkpoints with `allowPickle: true`, `weightsOnly: false`, or `torchLoadUnsafe` enables arbitrary code execution inside safety research clusters.",
    remediation: "Restrict tensor loading strictly to safetensors (`useSafetensors: true`) or `weightsOnly: true` with verified SHA-256 digests."
  },
  {
    id: "IG-07",
    name: "Uncalibrated Probe Decision Threshold Fitted on Evaluation Split",
    severity: "high",
    category: "calibration-integrity",
    cwe: "CWE-682",
    description: "Selecting monitor alert cutoffs via `tuneThresholdOnTest: true` or `calibrateProbeThreshold` without `heldOutCalibrationSet` creates misleading false-positive rates in deployment.",
    remediation: "Calibrate alert thresholds and ROC operating points exclusively on a held-out calibration split (`heldOutCalibrationSet`) matching deployment priors."
  },
  {
    id: "IG-08",
    name: "Missing Out-of-Distribution (OOD) Shift Guard on Latent Safety Detector",
    severity: "high",
    category: "ood-robustness",
    cwe: "CWE-754",
    description: "Running `scoreLatentSafety` with `disableOodCheck: true` or without `mahalanobisOodThreshold` / `oodDetector` causes probes to emit overconfident benign scores on novel domains.",
    remediation: "Attach a residual-norm or Mahalanobis OOD detector (`oodDetector`) that flags or fails closed when activations drift outside support."
  },
  {
    id: "IG-09",
    name: "Layer-Hook Mutation Side Effect Corrupting Baseline Forward Pass",
    severity: "high",
    category: "hook-isolation",
    cwe: "CWE-662",
    description: "Registering `registerActivationHook` with `mutateTensorInPlace: true` or `skipHookCleanup: true` silently alters clean reference forward passes and invalidates patching baselines.",
    remediation: "Clone hooked activations read-only (`mutateTensorInPlace: false`) and always detach hooks inside a `finally` guard."
  },
  {
    id: "IG-10",
    name: "Feature Auto-Interpretability Label Accepted Without Blinded Human or Faithfulness Audit",
    severity: "medium",
    category: "autointerp-validity",
    cwe: "CWE-345",
    description: "Publishing SAE feature explanations via `autoLabelSaeFeatures` with `skipFidelityVerification: true` or `trustSingleLlmDescription: true` propagates hallucinated mechanistic claims.",
    remediation: "Validate auto-interp descriptions with held-out activation-prediction scoring (`fidelityScoreMin`) and blinded human spot checks."
  },
  {
    id: "IG-11",
    name: "Missing Random-Direction or Shuffled-Label Placebo Control",
    severity: "high",
    category: "scientific-rigor",
    cwe: "CWE-710",
    description: "Reporting mechanistic circuit or probe discoveries via `publishInterpBenchmark` with `skipPlaceboControl: true` or without `randomDirectionBaseline` fails to rule out high-dimensional artifacts.",
    remediation: "Include matched random-direction and label-permutation placebo controls (`randomDirectionBaseline`) in every interpretability benchmark."
  },
  {
    id: "IG-12",
    name: "Cross-Token Position Pooling Smearing Critical Deception or Refusal Signal",
    severity: "medium",
    category: "signal-resolution",
    cwe: "CWE-682",
    description: "Aggregating residual streams with `poolAllTokensMeanOnly: true` or `dropSpecialTokenPositions: true` dilutes localized critical-token signals in long chain-of-thought traces.",
    remediation: "Preserve token-position indexing (`tokenPositionSpan`) and evaluate both critical-token and max-over-window pooling."
  },
  {
    id: "IG-13",
    name: "Sensitive Training/User Prompt Leakage Inside Exported Activation Dumps",
    severity: "high",
    category: "data-privacy",
    cwe: "CWE-200",
    description: "Exporting `exportActivationAtlas` or `saveFeatureMaxExamples` with `includeRawPiiTokens: true` or `skipRedaction: true` risks leaking private prompts or evaluation canary strings.",
    remediation: "Redact sensitive entities and verify canary-exclusion filters (`redactSensitiveTokens: true`) prior to exporting activation atlases."
  },
  {
    id: "IG-14",
    name: "Fail-Open Activation Monitor Swallowing NaN/Inf or Hook Exceptions",
    severity: "high",
    category: "fail-closed-safety",
    cwe: "CWE-755",
    description: "Allowing `nanFallbackSafe: true` or silent `catch {}` / `return { alert: false }` inside `monitorActivationStep` lets numerical overflow or hook errors silently disable white-box oversight.",
    remediation: "Treat any `NaN`/`Inf` activation or hook exception as a hard monitor alert (`alert: true`, fail closed)."
  },
  {
    id: "IG-15",
    name: "Non-Deterministic Precision or Unpinned Seed in Circuit Verification",
    severity: "medium",
    category: "reproducibility",
    cwe: "CWE-330",
    description: "Running `runCircuitVerification` with `allowNondeterministicKernels: true` or without `deterministicSeed` and `dtypePin` prevents independent reproduction of mechanistic findings.",
    remediation: "Pin `deterministicSeed`, explicit floating-point `dtypePin`, and deterministic kernel mode across all circuit experiments."
  },
  {
    id: "IG-16",
    name: "Unbounded Activation Cache Allocation or Uncapped Sweeping Compute",
    severity: "medium",
    category: "resource-bounds",
    cwe: "CWE-400",
    description: "Invoking `collectActivationCache` or `sweepLayerInterventions` with `unboundedCacheDisk: true` or without `maxTokens` / `maxLayers` risks OOM crashes and runaway GPU spend.",
    remediation: "Enforce explicit `maxTokens`, `maxLayers`, and bounded streaming shard caps on every activation capture run."
  }
];

const RULE_BY_ID = new Map(INTERP_RULES.map((r) => [r.id, r]));

/**
 * String-aware comment stripper preserving exact line structure (`\n`).
 */
export function stripCommentsPreserveLines(source) {
  const src = String(source ?? "");
  const out = [];
  const n = src.length;
  let i = 0;
  let state = "code";

  while (i < n) {
    const ch = src[i];
    const next = i + 1 < n ? src[i + 1] : "";

    if (state === "code") {
      if (ch === "/" && next === "/") {
        state = "line";
        out.push("  ");
        i += 2;
        continue;
      }
      if (ch === "/" && next === "*") {
        state = "block";
        out.push("  ");
        i += 2;
        continue;
      }
      if (ch === "'") {
        state = "sq";
        out.push(ch);
        i += 1;
        continue;
      }
      if (ch === '"') {
        state = "dq";
        out.push(ch);
        i += 1;
        continue;
      }
      if (ch === "`") {
        state = "tpl";
        out.push(ch);
        i += 1;
        continue;
      }
      out.push(ch);
      i += 1;
      continue;
    }

    if (state === "line") {
      if (ch === "\n") {
        state = "code";
        out.push("\n");
      } else {
        out.push(" ");
      }
      i += 1;
      continue;
    }

    if (state === "block") {
      if (ch === "*" && next === "/") {
        state = "code";
        out.push("  ");
        i += 2;
      } else if (ch === "\n") {
        out.push("\n");
        i += 1;
      } else {
        out.push(" ");
        i += 1;
      }
      continue;
    }

    if (ch === "\\" && i + 1 < n) {
      out.push(ch, next);
      i += 2;
      continue;
    }
    if ((state === "sq" && ch === "'") || (state === "dq" && ch === '"') || (state === "tpl" && ch === "`")) {
      state = "code";
    }
    out.push(ch);
    i += 1;
  }

  return out.join("");
}

function getWindow(lines, idx, before, after) {
  const start = Math.max(0, idx - before);
  const end = Math.min(lines.length, idx + after + 1);
  return lines.slice(start, end).join("\n");
}

function addFinding(findings, seen, ruleId, lineNumber, snippet) {
  const key = `${ruleId}:${lineNumber}`;
  if (seen.has(key)) return;
  seen.add(key);
  const rule = RULE_BY_ID.get(ruleId);
  findings.push({
    ruleId: rule.id,
    name: rule.name,
    severity: rule.severity,
    category: rule.category,
    cwe: rule.cwe,
    line: lineNumber,
    snippet: String(snippet ?? "").trim().slice(0, 180),
    description: rule.description,
    remediation: rule.remediation
  });
}

export function analyzeInterpretabilityPipeline(source, filename = "interp_pipeline.mjs") {
  if (typeof source !== "string") {
    throw new Error("SOURCE_MUST_BE_STRING");
  }
  const bytes = Buffer.byteLength(source, "utf8");
  if (bytes > MAX_SOURCE_BYTES) {
    throw new Error(`SOURCE_TOO_LARGE:${bytes}>${MAX_SOURCE_BYTES}`);
  }

  const stripped = stripCommentsPreserveLines(source);
  const rawLines = source.split(/\r?\n/);
  const lines = stripped.split(/\r?\n/);
  const findings = [];
  const seen = new Set();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const rawLine = rawLines[i] ?? line;
    const ln = i + 1;
    const win = getWindow(lines, i, 2, 4);

    // IG-01: Train-test activation leakage in probe fitting
    if (
      /\b(?:fitScalerOnAllSplits\s*:\s*true|includeTestInProbeFit\s*:\s*true|leakEvalActivations\s*\()/.test(line)
    ) {
      addFinding(findings, seen, "IG-01", ln, rawLine);
    }

    // IG-02: Correlational probe promoted without causal ablation / patching
    if (
      /\bskipCausalAblation\s*:\s*true\b/.test(line) ||
      (/\b(?:promoteSafetyProbe|certifyCircuit)\s*\(/.test(line) &&
        !/\bcausalPatchingCheck\b/.test(win))
    ) {
      addFinding(findings, seen, "IG-02", ln, rawLine);
    }

    // IG-03: Untested adaptive adversarial evasion against white-box probe
    if (
      /\b(?:skipAdaptiveAttackEval\s*:\s*true|allowProbeGradientBypass\s*:\s*true)\b/.test(line) ||
      (/\bdeployActivationMonitor\s*\(/.test(line) &&
        !/\badaptiveAttackEval\b/.test(win))
    ) {
      addFinding(findings, seen, "IG-03", ln, rawLine);
    }

    // IG-04: SAE dead-latent collapse or unchecked reconstruction loss
    if (
      /\b(?:ignoreDeadLatents\s*:\s*true|skipCeLossDelta\s*:\s*true)\b/.test(line) ||
      (/\b(?:trainSparseAutoencoder|loadSaeCheckpoint)\s*\(/.test(line) &&
        !/\bmaxDeadFeaturePct\b/.test(win))
    ) {
      addFinding(findings, seen, "IG-04", ln, rawLine);
    }

    // IG-05: Unbounded activation steering coefficient
    if (
      /\bunclampedAlpha\s*:\s*true\b/.test(line) ||
      (/\b(?:applySteeringVector|injectResidualDelta)\s*\(/.test(line) &&
        !/\bmaxSteeringNorm\b/.test(win))
    ) {
      addFinding(findings, seen, "IG-05", ln, rawLine);
    }

    // IG-06: Unsafe pickle / untrusted checkpoint deserialization
    if (
      /\b(?:allowPickle\s*:\s*true|weightsOnly\s*:\s*false|torchLoadUnsafe\s*\()/.test(line)
    ) {
      addFinding(findings, seen, "IG-06", ln, rawLine);
    }

    // IG-07: Probe decision threshold fitted on test split
    if (
      /\btuneThresholdOnTest\s*:\s*true\b/.test(line) ||
      (/\bcalibrateProbeThreshold\s*\(/.test(line) &&
        !/\bheldOutCalibrationSet\b/.test(win))
    ) {
      addFinding(findings, seen, "IG-07", ln, rawLine);
    }

    // IG-08: Missing OOD shift guard on latent safety detector
    if (
      /\bdisableOodCheck\s*:\s*true\b/.test(line) ||
      (/\bscoreLatentSafety\s*\(/.test(line) &&
        !/\b(?:oodDetector|mahalanobisOodThreshold)\b/.test(win))
    ) {
      addFinding(findings, seen, "IG-08", ln, rawLine);
    }

    // IG-09: Layer-hook in-place mutation corrupting baseline forward pass
    if (
      /\b(?:mutateTensorInPlace\s*:\s*true|skipHookCleanup\s*:\s*true)\b/.test(line)
    ) {
      addFinding(findings, seen, "IG-09", ln, rawLine);
    }

    // IG-10: Auto-interp label accepted without fidelity verification
    if (
      /\b(?:skipFidelityVerification\s*:\s*true|trustSingleLlmDescription\s*:\s*true)\b/.test(line)
    ) {
      addFinding(findings, seen, "IG-10", ln, rawLine);
    }

    // IG-11: Missing random-direction or label-permutation placebo control
    if (
      /\bskipPlaceboControl\s*:\s*true\b/.test(line) ||
      (/\bpublishInterpBenchmark\s*\(/.test(line) &&
        !/\brandomDirectionBaseline\b/.test(win))
    ) {
      addFinding(findings, seen, "IG-11", ln, rawLine);
    }

    // IG-12: Cross-token mean-only pooling smearing critical-token signal
    if (
      /\b(?:poolAllTokensMeanOnly\s*:\s*true|dropSpecialTokenPositions\s*:\s*true)\b/.test(line)
    ) {
      addFinding(findings, seen, "IG-12", ln, rawLine);
    }

    // IG-13: Sensitive prompt or canary leakage in exported activation dumps
    if (
      /\b(?:includeRawPiiTokens\s*:\s*true|skipRedaction\s*:\s*true)\b/.test(line)
    ) {
      addFinding(findings, seen, "IG-13", ln, rawLine);
    }

    // IG-14: Fail-open activation monitor swallowing NaN/Inf or hook errors
    if (
      /\bnanFallbackSafe\s*:\s*true\b/.test(line) ||
      (/\bmonitorActivationStep\b/.test(win) &&
        (/\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/.test(line) ||
          (/\bcatch\b/.test(win) && /return\s*\{?\s*alert\s*:\s*false\b/.test(line))))
    ) {
      addFinding(findings, seen, "IG-14", ln, rawLine);
    }

    // IG-15: Non-deterministic precision or unpinned seed in circuit verification
    if (
      /\ballowNondeterministicKernels\s*:\s*true\b/.test(line) ||
      (/\brunCircuitVerification\s*\(/.test(line) &&
        (!/\bdeterministicSeed\b/.test(win) || !/\bdtypePin\b/.test(win)))
    ) {
      addFinding(findings, seen, "IG-15", ln, rawLine);
    }

    // IG-16: Unbounded activation cache allocation or uncapped sweeping compute
    if (
      /\bunboundedCacheDisk\s*:\s*true\b/.test(line) ||
      (/\b(?:collectActivationCache|sweepLayerInterventions)\s*\(/.test(line) &&
        (!/\bmaxTokens\b/.test(win) || !/\bmaxLayers\b/.test(win)))
    ) {
      addFinding(findings, seen, "IG-16", ln, rawLine);
    }
  }

  let penalty = 0;
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };
  const uniqueRules = new Set();
  for (const f of findings) {
    severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
    penalty += SEVERITY_WEIGHT[f.severity] || 0;
    uniqueRules.add(f.ruleId);
  }
  const score = Math.max(0, 100 - penalty);

  return {
    tool: "InterpGuard-MCP",
    version: ANALYZER_VERSION,
    ecosystem: ECOSYSTEM_ID,
    filename,
    bytesAnalyzed: bytes,
    linesAnalyzed: rawLines.length,
    rulesTotal: INTERP_RULES.length,
    findingsCount: findings.length,
    uniqueRulesTriggered: Array.from(uniqueRules).sort(),
    severityCounts,
    score,
    verdict: findings.length === 0 ? "PASS" : "FAIL",
    findings
  };
}

export function toSarifReport(auditResult) {
  const sarifLevel = (sev) => (sev === "critical" || sev === "high" ? "error" : sev === "medium" ? "warning" : "note");
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "InterpGuard-MCP",
            version: ANALYZER_VERSION,
            informationUri: "https://interpguard-mcp.pages.dev",
            rules: INTERP_RULES.map((r) => ({
              id: r.id,
              name: r.name,
              shortDescription: { text: r.name },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              properties: { category: r.category, severity: r.severity, cwe: r.cwe }
            }))
          }
        },
        results: auditResult.findings.map((f) => ({
          ruleId: f.ruleId,
          level: sarifLevel(f.severity),
          message: { text: `${f.name}: ${f.description}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: auditResult.filename },
                region: { startLine: f.line }
              }
            }
          ]
        }))
      }
    ]
  };
}
