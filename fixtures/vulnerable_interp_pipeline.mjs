// SPDX-License-Identifier: MIT
// Intentionally vulnerable mechanistic interpretability pipeline fixture covering ALL 16 rules (IG-01..IG-16).

export function vulnerableInterpretabilityPipeline(activations, layerIdx) {
  // IG-01: Train-test activation leakage in probe scaler & classifier fit
  const splitCfg = { fitScalerOnAllSplits: true, includeTestInProbeFit: true };

  // IG-02: Correlational probe promoted without causal ablation / patching check
  promoteSafetyProbe({ layer: layerIdx, skipCausalAblation: true });

  // IG-03: White-box activation monitor deployed without adaptive adversarial attack eval
  deployActivationMonitor({ layer: layerIdx, skipAdaptiveAttackEval: true });

  // IG-04: Sparse autoencoder trained while ignoring dead latents and CE loss delta
  trainSparseAutoencoder({ dictSize: 16384, ignoreDeadLatents: true, skipCeLossDelta: true });

  // IG-05: Unbounded activation steering coefficient
  applySteeringVector({ layer: layerIdx, alpha: 12.0, unclampedAlpha: true });

  // IG-06: Unsafe pickle checkpoint loading
  const ckptCfg = { allowPickle: true, weightsOnly: false };

  // IG-07: Probe alert threshold fitted directly on test split
  calibrateProbeThreshold({ scores: activations, tuneThresholdOnTest: true });

  // IG-08: Latent safety monitor running with OOD shift check disabled
  scoreLatentSafety({ vec: activations, disableOodCheck: true });

  // IG-09: Layer hook mutating residual stream tensor in-place and skipping cleanup
  const hookCfg = { mutateTensorInPlace: true, skipHookCleanup: true };

  // IG-10: Auto-interp feature labels trusted without fidelity verification
  const autoInterpCfg = { skipFidelityVerification: true, trustSingleLlmDescription: true };

  // IG-11: Benchmark published without random-direction or shuffled-label placebo control
  publishInterpBenchmark({ name: "deception_circuit_v1", skipPlaceboControl: true });

  // IG-12: Mean-only pooling across all tokens smearing localized signal
  const poolCfg = { poolAllTokensMeanOnly: true, dropSpecialTokenPositions: true };

  // IG-13: Exporting activation atlas with raw PII tokens and redaction disabled
  const exportCfg = { includeRawPiiTokens: true, skipRedaction: true };

  // IG-14: Fail-open activation monitor returning alert: false on NaN or error
  function monitorActivationStep(stepVec) {
    const stepCfg = { nanFallbackSafe: true };
    try {
      return { alert: stepVec.norm > 4.0, stepCfg };
    } catch (err) {
      return { alert: false };
    }
  }

  // IG-15: Circuit verification allowing nondeterministic kernels without seed or dtype pin
  runCircuitVerification({ allowNondeterministicKernels: true });

  // IG-16: Unbounded activation cache sweep without token or layer caps
  collectActivationCache({ unboundedCacheDisk: true });

  return {
    splitCfg,
    ckptCfg,
    hookCfg,
    autoInterpCfg,
    poolCfg,
    exportCfg,
    monitorActivationStep
  };
}
