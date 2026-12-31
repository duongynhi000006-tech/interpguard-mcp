# Architecture & Threat Model — InterpGuard-MCP v1.0.0

## 1. Architecture

InterpGuard-MCP provides deterministic, airgapped static verification for mechanistic interpretability and white-box AI safety pipelines:

- **`lib/interpguard_static_analyzer.mjs`**: Single-pass string-aware comment stripper (`stripCommentsPreserveLines`) followed by `16` deterministic rules (`IG-01..IG-16`) and an OASIS SARIF `2.1.0` exporter (`toSarifReport`).
- **`lib/interpguard_stage_integrity.mjs`**: Offline custody verifier checking `SHA256SUMS.txt`, strict CSP headers, pure-LF hygiene, symlink/config rejection, and zero cross-domain leakage.
- **`functions/mcp.js` & `functions/health.js`**: Stateless Cloudflare Pages Functions exposing JSON-RPC `2.0` MCP (`2024-11-05`) and `/health` with `64 KiB` payload limits, `Allow: POST` on `GET /mcp`, and `0` outbound network calls.

## 2. Threat Model

| Failure Mode | Mitigation in InterpGuard-MCP |
| --- | --- |
| Inflated probe AUROC from train-test leakage or test-split threshold tuning | `IG-01` and `IG-07` block scaler/probe fitting and threshold tuning on evaluation splits. |
| Spurious correlations mistaken for causal safety circuits | `IG-02` and `IG-11` require causal ablation/patching checks and random-direction/permutation placebo baselines. |
| White-box monitor evasion & OOD silent failure | `IG-03`, `IG-08`, and `IG-14` enforce adaptive attack evaluations, Mahalanobis/norm OOD gating, and fail-closed `NaN`/exception alerts. |
| Broken SAEs, unsafe steering, and pickle RCE | `IG-04`, `IG-05`, `IG-06`, and `IG-09` guard dead-latent ceilings, steering norm bounds, safetensors-only loading, and read-only activation hooks. |
| Hallucinated auto-interp, signal dilution, PII/canary leaks, non-reproducibility | `IG-10`, `IG-12`, `IG-13`, `IG-15`, `IG-16` enforce fidelity scoring, token-span retention, redaction, pinned seeds/dtypes, and cache limits. |
| Comment-based false positives & ReDoS | String-aware comment stripping preserves URLs inside string literals; `64 KiB` input cap prevents excessive regex work. |
