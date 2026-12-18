import { AgentResult, AgentVerdict } from './types';

interface ConsensusInput {
  l1: AgentResult;
  l2: AgentResult;
  l3: AgentResult;
  l5: AgentResult;
}

interface ConsensusResult {
  verdict: AgentVerdict;
  confidence: number;
  reasons: string[];
  voteBreakdown: Record<string, AgentVerdict>;
}

/**
 * L4: ConsensusAgent
 *
 * Pure arithmetic aggregation. No LLM. No network calls.
 * Receives all four agent verdicts and applies the threshold rules.
 *
 * k=true gate rules (hard — no override):
 *   ANY BLOCK from any agent → final verdict is BLOCK
 *   3-of-4 PASS             → PASS
 *   2-of-4 PASS             → WARN
 *   1-of-4 or 0-of-4 PASS  → BLOCK
 *
 * The 3-of-4 threshold can only promote from WARN to PASS.
 * It can NEVER promote from BLOCK. A single BLOCK is always final.
 */
export class ConsensusAgent {
  readonly name = 'ConsensusAgent';

  run(input: ConsensusInput): ConsensusResult {
    const votes: Record<string, AgentVerdict> = {
      L1_StaticAnalysis: input.l1.verdict,
      L2_SemanticIntent: input.l2.verdict,
      L3_BehaviorSimulation: input.l3.verdict,
      L5_Provenance: input.l5.verdict,
    };

    const verdicts = Object.values(votes);

    // Hard rule: any single BLOCK terminates consensus — no override allowed
    const blockVotes = verdicts.filter((v) => v === 'BLOCK');
    if (blockVotes.length > 0) {
      const blockers = Object.entries(votes)
        .filter(([, v]) => v === 'BLOCK')
        .map(([name]) => name);
      return {
        verdict: 'BLOCK',
        confidence: 1.0,
        reasons: [`BLOCK issued by: ${blockers.join(', ')}`],
        voteBreakdown: votes,
      };
    }

    const passCount = verdicts.filter((v) => v === 'PASS').length;
    const warnCount = verdicts.filter((v) => v === 'WARN').length;

    // 3-of-4 PASS required to clear with PASS verdict
    if (passCount >= 3) {
      const warnAgents = Object.entries(votes)
        .filter(([, v]) => v === 'WARN')
        .map(([name]) => name);
      const reasons =
        warnAgents.length > 0
          ? [`3-of-4 agents passed. Warning from: ${warnAgents.join(', ')}`]
          : ['All 4 agents passed'];
      return {
        verdict: 'PASS',
        confidence: passCount === 4 ? 1.0 : 0.85,
        reasons,
        voteBreakdown: votes,
      };
    }

    // 2 PASS, 2 WARN or worse → WARN
    return {
      verdict: 'WARN',
      confidence: 0.5,
      reasons: [`Insufficient consensus: ${passCount} PASS, ${warnCount} WARN out of 4 agents`],
      voteBreakdown: votes,
    };
  }
}

export const consensusAgent = new ConsensusAgent();
