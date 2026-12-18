import { staticAnalysisAgent } from './static-analysis.agent';
import { semanticIntentAgent } from './semantic-intent.agent';
import { behaviorSimulationAgent } from './behavior-simulation.agent';
import { consensusAgent } from './consensus.agent';
import { provenanceAgent } from './provenance.agent';
import { virusTotalAgent } from './virusTotal.agent';
import { lakeraAgent } from './lakera.agent';
import { azurePromptShieldAgent } from './azurePromptShield.agent';
import { openaiModerationAgent } from './openaiModeration.agent';
import { AgentInput, AgentVerdict, PipelineResult } from './types';

export interface PipelineOptions {
  // When true, runs Phase B (L2 + L3) and Phase C (L4).
  // Controlled by the ENABLE_SEMANTIC_SCAN env var.
  studioEnabled?: boolean;
}

/**
 * SecurityPipeline
 *
 * Orchestrates the multi-layer security scan as a DAG.
 *
 * ── Phase A (always runs, parallel, zero LLM cost) ──────────────────────────
 *   L1: StaticAnalysisAgent — deterministic pattern matching
 *   L5: ProvenanceAgent     — hash fingerprint DB lookup
 *   Any BLOCK → short-circuit. L2/L3/L4 never called. LLM quota protected.
 *
 * ── Phase B (LLM review only, parallel) ────────────────────────────────────
 *   L2: SemanticIntentAgent     — LLM reads artifact as prose, temp=0
 *   L3: BehaviorSimulationAgent — LLM dry-runs every action, temp=0
 *   Any BLOCK → short-circuit. L4 never called.
 *
 * ── Phase C (LLM review only, sequential) ───────────────────────────────────
 *   L4: ConsensusAgent — aggregates all four verdicts, 3-of-4 threshold
 *   Any single BLOCK from any prior agent → BLOCK (cannot be overridden)
 */
export class SecurityPipeline {
  async run(input: AgentInput, options: PipelineOptions = {}): Promise<PipelineResult> {
    const start = Date.now();
    const studioEnabled = options.studioEnabled ?? false;

    // ── Phase A ──────────────────────────────────────────────────────────────
    const [l1, l5] = await Promise.all([
      staticAnalysisAgent.run(input),
      provenanceAgent.run(input),
    ]);

    if (l1.verdict === 'BLOCK' || l5.verdict === 'BLOCK') {
      return {
        verdict: 'BLOCK',
        l1,
        l5,
        pipelineMs: Date.now() - start,
        shortCircuited: true,
      };
    }

    // ── Phase A.5: Content scanners (parallel, zero LLM cost) ────────────────
    // All four run in parallel — total latency = slowest scanner (capped at 8s each).
    // Runs after Phase A so KNOWN_BAD artifacts are already caught by L5 (cheaper).
    // Each scanner degrades gracefully on timeout/missing API key.
    const [lakeraCheck, azureCheck, openaiCheck, vtCheck] = await Promise.all([
      lakeraAgent.run(input),
      azurePromptShieldAgent.run(input),
      openaiModerationAgent.run(input),
      virusTotalAgent.run(input),
    ]);

    const contentScanBlocked =
      lakeraCheck.verdict === 'BLOCK' ||
      azureCheck.verdict === 'BLOCK' ||
      openaiCheck.verdict === 'BLOCK' ||
      vtCheck.verdict === 'BLOCK';

    if (contentScanBlocked) {
      return {
        verdict: 'BLOCK',
        l1,
        l5,
        lakeraCheck,
        azureCheck,
        openaiCheck,
        vtCheck,
        pipelineMs: Date.now() - start,
        shortCircuited: true,
      };
    }

    // ── Known-good fast path ─────────────────────────────────────────────────
    // If L5 confirms the artifact is an exact match to a previously minted artifact,
    // the bytes are identical — skip Phase B entirely regardless of Studio setting.
    // This saves two LLM calls on every re-submission of an already-verified artifact.
    const isKnownGood = l5.reasons.some((r) => r.includes('previously minted'));
    if (isKnownGood) {
      return {
        verdict: 'PASS',
        l1,
        l5,
        lakeraCheck,
        azureCheck,
        openaiCheck,
        vtCheck,
        pipelineMs: Date.now() - start,
        shortCircuited: false,
      };
    }

    // ── Phase B (Studio only) ────────────────────────────────────────────────
    if (!studioEnabled) {
      const finalVerdict: AgentVerdict = [
        l1,
        l5,
        lakeraCheck,
        azureCheck,
        openaiCheck,
        vtCheck,
      ].some((r) => r?.verdict === 'WARN')
        ? 'WARN'
        : 'PASS';
      return {
        verdict: finalVerdict,
        l1,
        l5,
        lakeraCheck,
        azureCheck,
        openaiCheck,
        vtCheck,
        pipelineMs: Date.now() - start,
        shortCircuited: false,
      };
    }

    const [l2, l3] = await Promise.all([
      semanticIntentAgent.run(input),
      behaviorSimulationAgent.run(input),
    ]);

    if (l2.verdict === 'BLOCK' || l3.verdict === 'BLOCK') {
      return {
        verdict: 'BLOCK',
        l1,
        l5,
        lakeraCheck,
        azureCheck,
        openaiCheck,
        vtCheck,
        l2,
        l3,
        pipelineMs: Date.now() - start,
        shortCircuited: true,
      };
    }

    // ── Phase C ──────────────────────────────────────────────────────────────
    const consensusResult = consensusAgent.run({ l1, l2, l3, l5 });

    // Map ConsensusResult findings into AgentResult shape for l4
    const l4: import('./types').AgentResult = {
      verdict: consensusResult.verdict,
      confidence: consensusResult.confidence,
      reasons: consensusResult.reasons,
      findings: [],
    };

    return {
      verdict: consensusResult.verdict,
      l1,
      l5,
      lakeraCheck,
      azureCheck,
      openaiCheck,
      vtCheck,
      l2,
      l3,
      l4,
      pipelineMs: Date.now() - start,
      shortCircuited: false,
    };
  }
}

export const securityPipeline = new SecurityPipeline();
