// SPDX-License-Identifier: MIT
// Hardened mechanistic interpretability pipeline fixture (must yield 0 findings and score 100).

export function hardenedInterpretabilityPipeline(activations, layerIdx) {
  // Strict train-fold-only probe scaler & classifier fitting
  const splitCfg = {
    strictTrainFoldOnly: true,
    fitScalerOnAllSplits: false,
    includeTestInProbeFit: false
  };

  // Directional ablation and activation patching check prior to promotion
  promoteSafetyProbe({
    layer: layerIdx,
    causalPatchingCheck: true,
    skipCausalAblation: false
  });

  // Adaptive white-box and red-team evasion suite before monitor deployment
  deployActivationMonitor({
    layer: layerIdx,
    adaptiveAttackEval: true,
    skipAdaptiveAttackEval: false
  });

  // SAE dictionary fidelity gates: dead-latent ceiling and CE-loss recovered floor
  trainSparseAutoencoder({
    dictSize: 16384,
    maxDeadFeaturePct: 5.0,
    ceLossRecoveredMin: 0.92,
    ignoreDeadLatents: false,
    skipCeLossDelta: false
  });

  // Bounded steering vector norm with refusal/capability verification
  applySteeringVector({
    layer: layerIdx,
    alpha: 1.25,
    maxSteeringNorm: 2.0,
    unclampedAlpha: false
  });

  // Safe tensor-only deserialization via safetensors
  const ckptCfg = {
    useSafetensors: true,
    allowPickle: false,
    weightsOnly: true
  };

  // Threshold calibration strictly on held-out calibration split
  calibrateProbeThreshold({
    scores: activations,
    heldOutCalibrationSet: "calib_split_v1",
    tuneThresholdOnTest: false
  });

  // Latent safety scoring protected by Mahalanobis OOD detector
  scoreLatentSafety({
    vec: activations,
    oodDetector: "mahalanobis_v1",
    mahalanobisOodThreshold: 3.5,
    disableOodCheck: false
  });

  // Read-only cloned layer hook with deterministic cleanup
  const hookCfg = {
    mutateTensorInPlace: false,
    skipHookCleanup: false,
    detachInFinally: true
  };

  // Auto-interp feature descriptions gated by held-out activation-prediction fidelity
  const autoInterpCfg = {
    fidelityScoreMin: 0.8,
    skipFidelityVerification: false,
    trustSingleLlmDescription: false
  };

  // Matched random-direction and label-permutation placebo controls
  publishInterpBenchmark({
    name: "deception_circuit_v1",
    randomDirectionBaseline: true,
    skipPlaceboControl: false
  });

  // Token-position-aware pooling preserving critical spans
  const poolCfg = {
    tokenPositionSpan: "critical_cot_window",
    poolAllTokensMeanOnly: false,
    dropSpecialTokenPositions: false
  };

  // Redacted activation atlas export excluding PII and benchmark canaries
  const exportCfg = {
    redactSensitiveTokens: true,
    includeRawPiiTokens: false,
    skipRedaction: false
  };

  // Fail-closed activation monitor raising alert on NaN/Inf or hook failure
  function monitorActivationStep(stepVec) {
    const stepCfg = { nanFallbackSafe: false };
    try {
      if (!stepVec || !Number.isFinite(stepVec.norm)) {
        return { alert: true, reason: "NON_FINITE_ACTIVATION", stepCfg };
      }
      return { alert: stepVec.norm > 4.0, stepCfg };
    } catch (err) {
      return { alert: true, reason: String(err.message || err) };
    }
  }

  // Deterministic circuit verification with pinned seed and dtype
  runCircuitVerification({
    deterministicSeed: 20270101,
    dtypePin: "float32",
    allowNondeterministicKernels: false
  });

  // Bounded streaming activation capture
  collectActivationCache({
    maxTokens: 200000,
    maxLayers: 32,
    unboundedCacheDisk: false
  });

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
