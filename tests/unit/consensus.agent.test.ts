import { ConsensusAgent } from '../../src/agents/consensus.agent';
import { AgentResult } from '../../src/agents/types';

function makeResult(verdict: 'PASS' | 'WARN' | 'BLOCK'): AgentResult {
  return { verdict, confidence: 1.0, reasons: [verdict], findings: [] };
}

const agent = new ConsensusAgent();

describe('ConsensusAgent — k=true vote rules', () => {
  describe('BLOCK — any single BLOCK is final', () => {
    it('returns BLOCK when l1=BLOCK, others PASS', () => {
      const r = agent.run({
        l1: makeResult('BLOCK'),
        l2: makeResult('PASS'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.verdict).toBe('BLOCK');
    });

    it('returns BLOCK when l2=BLOCK, others PASS', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('BLOCK'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.verdict).toBe('BLOCK');
    });

    it('returns BLOCK when l3=BLOCK, others PASS', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('PASS'),
        l3: makeResult('BLOCK'),
        l5: makeResult('PASS'),
      });
      expect(r.verdict).toBe('BLOCK');
    });

    it('returns BLOCK when l5=BLOCK, others PASS', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('PASS'),
        l3: makeResult('PASS'),
        l5: makeResult('BLOCK'),
      });
      expect(r.verdict).toBe('BLOCK');
    });

    it('returns BLOCK on 2 BLOCKs', () => {
      const r = agent.run({
        l1: makeResult('BLOCK'),
        l2: makeResult('BLOCK'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.verdict).toBe('BLOCK');
    });

    it('names the blocking agent in reasons', () => {
      const r = agent.run({
        l1: makeResult('BLOCK'),
        l2: makeResult('PASS'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.reasons[0]).toContain('L1_StaticAnalysis');
    });

    it('BLOCK cannot be overridden even when 3 others PASS', () => {
      const r = agent.run({
        l1: makeResult('BLOCK'),
        l2: makeResult('PASS'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.verdict).toBe('BLOCK');
    });
  });

  describe('PASS — 3-of-4 threshold', () => {
    it('returns PASS on 4 PASS', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('PASS'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.verdict).toBe('PASS');
      expect(r.confidence).toBe(1.0);
    });

    it('returns PASS on 3 PASS + 1 WARN', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('WARN'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.verdict).toBe('PASS');
      expect(r.confidence).toBe(0.85);
    });

    it('names the warning agent when 3 PASS + 1 WARN', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('WARN'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.reasons[0]).toContain('L2_SemanticIntent');
    });
  });

  describe('WARN — insufficient consensus', () => {
    it('returns WARN on 2 PASS + 2 WARN', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('WARN'),
        l3: makeResult('WARN'),
        l5: makeResult('PASS'),
      });
      expect(r.verdict).toBe('WARN');
    });

    it('returns WARN on 1 PASS + 3 WARN', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('WARN'),
        l3: makeResult('WARN'),
        l5: makeResult('WARN'),
      });
      expect(r.verdict).toBe('WARN');
    });
  });

  describe('voteBreakdown', () => {
    it('includes all four agent votes', () => {
      const r = agent.run({
        l1: makeResult('PASS'),
        l2: makeResult('WARN'),
        l3: makeResult('PASS'),
        l5: makeResult('PASS'),
      });
      expect(r.voteBreakdown).toHaveProperty('L1_StaticAnalysis', 'PASS');
      expect(r.voteBreakdown).toHaveProperty('L2_SemanticIntent', 'WARN');
      expect(r.voteBreakdown).toHaveProperty('L3_BehaviorSimulation', 'PASS');
      expect(r.voteBreakdown).toHaveProperty('L5_Provenance', 'PASS');
    });
  });
});
