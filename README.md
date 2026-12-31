# InterpGuard-MCP v1.0.0 — Deterministic Mechanistic Interpretability & Activation-Probe Verification Suite

**InterpGuard-MCP** is a zero-dependency, deterministic static verifier and OASIS SARIF 2.1.0 MCP server designed to catch methodological, causal, security, and fail-open flaws in mechanistic interpretability, sparse autoencoder (SAE), white-box activation probe, and causal steering pipelines.

## Why InterpGuard-MCP Matters for Technical AI Safety

White-box safety monitors (deception probes, refusal circuits, SAE latent guards, and residual-stream steering) are increasingly proposed as load-bearing risk-reduction defenses for advanced AI systems. Yet subtle pipeline bugs — fitting activation scalers across train and test splits, promoting correlational probes without causal patching, skipping adaptive white-box evasion checks, ignoring SAE dead-latent collapse, deserializing pickle checkpoints, or letting NaN activations fail open — create false confidence that collapses in deployment.

InterpGuard-MCP enforces `16` deterministic verification checks (`IG-01..IG-16`) before interpretability code, benchmarks, or deployment probes are trusted, with string-aware comment stripping and zero external dependencies.

## Complete Rule Catalog (`IG-01..IG-16`)

| ID | Rule Name | Severity | CWE |
| --- | --- | --- | --- |
| `IG-01` | Train-Test Activation Leakage in Linear or Non-Linear Probe Fitting | critical | CWE-200 |
| `IG-02` | Unverified Causal Faithfulness (Correlational Probe Promoted Without Ablation) | critical | CWE-345 |
| `IG-03` | Gradient-Obfuscation or Untested Adversarial Evasion Against White-Box Probe | critical | CWE-693 |
| `IG-04` | Sparse Autoencoder (SAE) Dead-Latent Collapse or Unchecked Reconstruction Loss | high | CWE-682 |
| `IG-05` | Unbounded Activation Steering Coefficient Destroying Capability or Safety | critical | CWE-20 |
| `IG-06` | Unsafe Pickle or Untrusted Checkpoint Deserialization in Interpretability Pipeline | critical | CWE-502 |
| `IG-07` | Uncalibrated Probe Decision Threshold Fitted on Evaluation Split | high | CWE-682 |
| `IG-08` | Missing Out-of-Distribution (OOD) Shift Guard on Latent Safety Detector | high | CWE-754 |
| `IG-09` | Layer-Hook Mutation Side Effect Corrupting Baseline Forward Pass | high | CWE-662 |
| `IG-10` | Feature Auto-Interpretability Label Accepted Without Blinded Human or Faithfulness Audit | medium | CWE-345 |
| `IG-11` | Missing Random-Direction or Shuffled-Label Placebo Control | high | CWE-710 |
| `IG-12` | Cross-Token Position Pooling Smearing Critical Deception or Refusal Signal | medium | CWE-682 |
| `IG-13` | Sensitive Training/User Prompt Leakage Inside Exported Activation Dumps | high | CWE-200 |
| `IG-14` | Fail-Open Activation Monitor Swallowing NaN/Inf or Hook Exceptions | high | CWE-755 |
| `IG-15` | Non-Deterministic Precision or Unpinned Seed in Circuit Verification | medium | CWE-330 |
| `IG-16` | Unbounded Activation Cache Allocation or Uncapped Sweeping Compute | medium | CWE-400 |

## Quickstart (Zero Dependencies, Node.js `>= 20`)

```bash
node scripts/interpguard_cli.mjs --self-test
node scripts/interpguard_cli.mjs --verify-stage
node scripts/interpguard_cli.mjs --audit fixtures/vulnerable_interp_pipeline.mjs --format sarif
node --test tests/test_interpguard_clean_public.mjs
```

## MCP Tools

- `audit_interpretability_pipeline`: Runs all `16` deterministic rules (`IG-01..IG-16`) against an interpretability or probe module (`<= 64 KiB`).
- `list_interp_rules`: Lists all `16` rules with severities, CWEs, and remediations.
- `generate_sarif_report`: Emits an OASIS SARIF `2.1.0` report for CI gating.

## License

MIT — Copyright (c) 2026 Nguyen Quang Huy (`oddball`).
