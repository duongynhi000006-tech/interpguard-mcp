# Coefficient Giving (Technical AI Safety) — Clean Portal Application Copy

- **Program**: Coefficient Giving — Technical AI Safety Funding Proposal (formerly Open Philanthropy Technical AI Safety)
- **Live Portal Verified**: Direct Airtable Form `https://airtable.com/appQ16Ch8vqUbqIpW/pagAN03p4OVKqzZ84/form` (`HTTP 200`, `0` CAPTCHA, `0` login wall, `0` mandatory LinkedIn or file upload; explicitly accepts GitHub profile and text-only submission)
- **Requested Funding**: **`$100,000 USD`** over **`12 months`** (matches live form guidance: *"We're usually not the best fit for requests under $100k"* and *"we generally prefer to err shorter for newer, untested projects"*)
- **Live Companion Repo**: `https://github.com/duongynhi000006-tech/interpguard-mcp`
- **Live Companion MCP / Health**: `https://interpguard-mcp.pages.dev/mcp` / `https://interpguard-mcp.pages.dev/health`

---

## Exact Airtable Form Field-by-Field Mapping (Live-Extracted)

1. **Full name (`*`)**: `Nguyen Quang Huy`
2. **Email address (`*`)**: `duongynhi000005@gmail.com`
3. **Public profile or online presence**:
   `https://github.com/duongynhi000006-tech, https://github.com/duongynhi000006-tech/interpguard-mcp, https://interpguard-mcp.pages.dev`
4. **Resume or CV (optional)**: *(leave blank — public GitHub & live verifier links provided above)*
5. **Project name (`*`, max 36 characters — exact `32` chars)**:
   `InterpGuard: White-Box Verifier`
6. **What are you working on? (`*`)**:
   `We are building InterpGuard, an open-source, deterministic verification suite and empirical stress-test harness for mechanistic interpretability, sparse autoencoders (SAEs), white-box activation probes, and causal steering monitors used in AI safety. A working zero-dependency prototype (InterpGuard-MCP v1.0.0, implementing 16 deterministic static verification rules IG-01..IG-16 with OASIS SARIF 2.1.0 CI output) is already live at https://github.com/duongynhi000006-tech/interpguard-mcp and https://interpguard-mcp.pages.dev. With funding, we will expand InterpGuard into a full Python/PyTorch static + dynamic falsification harness that audits open-source interpretability repos and white-box deception/refusal probes against train-test activation leakage, missing causal ablations, dead-latent SAE collapse, adaptive white-box evasion, OOD distribution drift, and fail-open NaN/hook handling.`
7. **Are you applying for funding to continue work that was previously funded by CG's Technical AI Safety team? (`*`)**: `No`
8. **Do you have, or have you applied for, funding from other funders for this project?**:
   `No other funder covers InterpGuard. Separately, I maintain independent proposals for unrelated static control-plane verification and oversight-dataset evaluation with separate scopes, codebases, and zero budget overlap.`
9. **Have you applied to CG for other grants in the past?**: `No`
10. **How does your work aim to reduce risks from transformative AI? (`*`)**:
    `White-box monitoring (linear/non-linear deception probes, SAE feature detectors, and activation steering) is a core pillar of prosaic AI control and catastrophic risk mitigation, because behavioral black-box oversight alone can be defeated by deceptive alignment or evaluation-aware models. However, white-box defenses fail catastrophically if labs deploy probes whose reported AUROC rests on subtle methodological leaks (scaler leakage across splits, test-tuned alert thresholds, correlational directions that fail causal patching, unmeasured OOD collapse, or fail-open exception paths) or unsafe deserialization (pickle checkpoints). InterpGuard directly reduces transformative AI risk by turning interpretability rigor into an automated, reproducible pre-deployment gate: (1) catching 16 concrete static pipeline anti-patterns before experiments run, (2) running standardized causal ablation, random-direction placebo, and adaptive white-box evasion falsification checks on open-weight models, and (3) producing empirical evidence on which white-box monitors genuinely survive distribution shift and adaptive adversaries versus which give false safety assurance.`
11. **What would you do with funding?**:
    `12-month execution plan organized into four verifiable quarterly milestones:
- Q1 (Months 1–3): Ship Python/PyTorch AST + runtime hook verifier covering all 16 rules (IG-01..IG-16) across TransformerLens, nnsight, and SAELens pipelines, plus zero-overhead CI SARIF GitHub Action and safetensors-only checkpoint guard.
- Q2 (Months 4–6): Build the Dynamic Falsification Suite testing open-weight deception/refusal probes on matched random-direction placebos, directional causal ablation, Mahalanobis OOD shift, and adaptive latent-space evasion attacks; publish baseline falsification rates across 15+ public interpretability repos.
- Q3 (Months 7–9): Benchmark SAE dead-latent recovery, steering-norm capability/safety Pareto frontiers, and critical-token vs mean-pooling resolution across 7B–70B open-weight models; release reproducible container images and failure-mode dataset.
- Q4 (Months 10–12): Integrate automated guardrails with community evaluation frameworks, publish an open empirical report quantifying which white-box monitors remain robust under adaptive pressure, and hand off clean MIT-licensed maintenance documentation.`
12. **Who is involved?**:
    `Nguyen Quang Huy (Independent Systems & ML Verification Engineer, based in Vietnam) — 1.0 FTE Principal Investigator leading architecture, static/dynamic verification engineering, and reproducible benchmarking. Track record includes zero-dependency static analyzers, OASIS SARIF 2.1.0 security/alignment verifiers, and airgapped evaluation harnesses (working prototype live at https://github.com/duongynhi000006-tech/interpguard-mcp). The grant supports 1.0 FTE PI plus part-time contracted red-team/interpretability collaborators (0.4 FTE equivalent during Q2–Q3) for independent blinded verification of adaptive probe attacks.`
13. **What's the rough amount you're asking for? (USD)**: `100000`
14. **Detailed budget**:
    `12-month total: $100,000 USD:
- Principal Investigator stipend & core engineering (1.0 FTE, 12 months): $54,000 (54%)
- Open-weight GPU compute for 7B–70B activation caching, SAE fidelity audits, causal patching & adaptive evasion sweeps: $22,000 (22%)
- Contracted independent interpretability/red-team reviewers for blinded probe falsification & auto-interp fidelity audits (Q2–Q3): $16,000 (16%)
- Reproducible CI infrastructure, airgapped test clusters, safetensors artifact hosting & documentation: $8,000 (8%)`
15. **Significantly increased budget scenario**:
    `At 2x ($200,000 over 12–18 months), we would (1) hire a dedicated full-time mechanistic interpretability research engineer (+$60k) to co-develop formal adaptive white-box attack suites across 70B+ reasoning models, and (2) expand GPU compute (+$40k) to run continuous automated falsification sweeps over newly released open-source SAEs and safety probes, publishing a living public robustness leaderboard of white-box monitors.`
16. **Are you facing any deadlines?**: `No urgent external deadline; ready to start immediately upon grant approval.`
17. **References (optional)**: `Available upon request during deeper technical review; working code, deterministic test suite, and live MCP endpoint are immediately verifiable at https://github.com/duongynhi000006-tech/interpguard-mcp and https://interpguard-mcp.pages.dev.`
18. **Information sharing (`*`)**: Select `Other potential funders` and `Other researchers and advisors working in this space`
19. **Feel free to say more on the above**: `Happy for Coefficient Giving to share this proposal and open-source prototype with technical AI safety researchers, advisors, and aligned co-funders.`
20. **Anything else we should know?**: `The live zero-dependency prototype (InterpGuard-MCP v1.0.0) passes 100% deterministic unit tests (16/16 rules on vulnerable fixture, 0 false positives on hardened fixture, string-aware comment stripping, strict no-script CSP) and can be inspected directly via GitHub or POST /mcp.`
21. **How did you hear about this form?**: `AISafety.com/funding directory`
