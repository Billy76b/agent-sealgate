import { ArtifactType, Platform } from '../../src/generated/tenantClient';
import { SecurityPipeline } from '../../src/agents/pipeline';
import { AgentInput, AgentResult } from '../../src/agents/types';

// ── Mock all five agents ────────────────────────────────────────────────────
const mockL1Run = jest.fn();
const mockL5Run = jest.fn();
const mockL2Run = jest.fn();
const mockL3Run = jest.fn();
const mockConsensusRun = jest.fn();

jest.mock('../../src/agents/static-analysis.agent', () => ({
  staticAnalysisAgent: { run: (...args: any[]) => mockL1Run(...args) },
}));

jest.mock('../../src/agents/provenance.agent', () => ({
  provenanceAgent: { run: (...args: any[]) => mockL5Run(...args) },
}));

jest.mock('../../src/agents/semantic-intent.agent', () => ({
  semanticIntentAgent: { run: (...args: any[]) => mockL2Run(...args) },
}));

jest.mock('../../src/agents/behavior-simulation.agent', () => ({
  behaviorSimulationAgent: { run: (...args: any[]) => mockL3Run(...args) },
}));

jest.mock('../../src/agents/consensus.agent', () => ({
  consensusAgent: {
    run: (...args: any[]) => mockConsensusRun(...args),
  },
}));

const baseInput: AgentInput = {
  code: '{"name":"test","description":"Test","prompt":"Do the thing"}',
  type: ArtifactType.SLASH_COMMAND,
  platform: Platform.CLAUDE_CODE,
  userId: 'user_1',
  parsed: { name: 'test', description: 'Test', prompt: 'Do the thing' },
};

function passResult(overrides: Partial<AgentResult> = {}): AgentResult {
  return { verdict: 'PASS', confidence: 1.0, reasons: ['ok'], findings: [], ...overrides };
}
function warnResult(overrides: Partial<AgentResult> = {}): AgentResult {
  return { verdict: 'WARN', confidence: 0.7, reasons: ['warn'], findings: [], ...overrides };
}
function blockResult(overrides: Partial<AgentResult> = {}): AgentResult {
  return { verdict: 'BLOCK', confidence: 1.0, reasons: ['blocked'], findings: [], ...overrides };
}

const pipeline = new SecurityPipeline();

beforeEach(() => {
  jest.clearAllMocks();
});

describe('SecurityPipeline', () => {
  describe('Phase A — always runs', () => {
    it('returns PASS when both L1 and L5 PASS (no studio)', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult());

      const result = await pipeline.run(baseInput);

      expect(result.verdict).toBe('PASS');
      expect(result.l1.verdict).toBe('PASS');
      expect(result.l5.verdict).toBe('PASS');
      expect(result.l2).toBeUndefined();
      expect(result.l3).toBeUndefined();
      expect(result.l4).toBeUndefined();
    });

    it('short-circuits on L1 BLOCK without calling L2/L3/L4', async () => {
      mockL1Run.mockResolvedValue(blockResult());
      mockL5Run.mockResolvedValue(passResult());

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(result.verdict).toBe('BLOCK');
      expect(result.shortCircuited).toBe(true);
      expect(mockL2Run).not.toHaveBeenCalled();
      expect(mockL3Run).not.toHaveBeenCalled();
      expect(mockConsensusRun).not.toHaveBeenCalled();
    });

    it('short-circuits on L5 BLOCK without calling L2/L3/L4', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(blockResult());

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(result.verdict).toBe('BLOCK');
      expect(result.shortCircuited).toBe(true);
      expect(mockL2Run).not.toHaveBeenCalled();
    });

    it('propagates WARN verdict when either L1 or L5 warns, no studio', async () => {
      mockL1Run.mockResolvedValue(warnResult());
      mockL5Run.mockResolvedValue(passResult());

      const result = await pipeline.run(baseInput);

      expect(result.verdict).toBe('WARN');
    });
  });

  describe('Known-good fast path', () => {
    it('still runs Phase B for minted content, so its warnings are not lost', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult({ reasons: ['previously minted artifact'] }));
      mockL2Run.mockResolvedValue(passResult());
      mockL3Run.mockResolvedValue(passResult());
      mockConsensusRun.mockReturnValue({
        verdict: 'WARN',
        confidence: 1.0,
        reasons: [],
        voteBreakdown: {},
      });

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(result.verdict).toBe('WARN');
      expect(mockL2Run).toHaveBeenCalledTimes(1);
    });

    it('does NOT skip Phase B when L5 reason does not include "previously minted"', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult({ reasons: ['new artifact'] }));
      mockL2Run.mockResolvedValue(passResult());
      mockL3Run.mockResolvedValue(passResult());
      mockConsensusRun.mockReturnValue({
        verdict: 'PASS',
        confidence: 1.0,
        reasons: [],
        voteBreakdown: {},
      });

      await pipeline.run(baseInput, { studioEnabled: true });

      expect(mockL2Run).toHaveBeenCalledTimes(1);
    });
  });

  describe('Phase B — Studio only', () => {
    it('skips L2/L3/L4 when studioEnabled is false', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult({ reasons: ['new artifact'] }));

      await pipeline.run(baseInput, { studioEnabled: false });

      expect(mockL2Run).not.toHaveBeenCalled();
      expect(mockL3Run).not.toHaveBeenCalled();
    });

    it('runs L2 and L3 in parallel when studio enabled', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult({ reasons: ['new artifact'] }));
      mockL2Run.mockResolvedValue(passResult());
      mockL3Run.mockResolvedValue(passResult());
      mockConsensusRun.mockReturnValue({
        verdict: 'PASS',
        confidence: 1.0,
        reasons: [],
        voteBreakdown: {},
      });

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(mockL2Run).toHaveBeenCalledTimes(1);
      expect(mockL3Run).toHaveBeenCalledTimes(1);
      expect(result.l2).toBeDefined();
      expect(result.l3).toBeDefined();
    });

    it('short-circuits on L2 BLOCK without calling consensus', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult({ reasons: ['new artifact'] }));
      mockL2Run.mockResolvedValue(blockResult());
      mockL3Run.mockResolvedValue(passResult());

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(result.verdict).toBe('BLOCK');
      expect(result.shortCircuited).toBe(true);
      expect(mockConsensusRun).not.toHaveBeenCalled();
    });

    it('short-circuits on L3 BLOCK without calling consensus', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult({ reasons: ['new artifact'] }));
      mockL2Run.mockResolvedValue(passResult());
      mockL3Run.mockResolvedValue(blockResult());

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(result.verdict).toBe('BLOCK');
      expect(result.shortCircuited).toBe(true);
    });
  });

  describe('Phase C — Consensus', () => {
    beforeEach(() => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult({ reasons: ['new artifact'] }));
      mockL2Run.mockResolvedValue(passResult());
      mockL3Run.mockResolvedValue(passResult());
    });

    it('uses consensus verdict as final verdict', async () => {
      mockConsensusRun.mockReturnValue({
        verdict: 'PASS',
        confidence: 1.0,
        reasons: [],
        voteBreakdown: {},
      });

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(result.verdict).toBe('PASS');
      expect(result.l4).toBeDefined();
      expect(result.l4!.verdict).toBe('PASS');
    });

    it('propagates WARN from consensus', async () => {
      mockL2Run.mockResolvedValue(warnResult());
      mockConsensusRun.mockReturnValue({
        verdict: 'WARN',
        confidence: 0.7,
        reasons: ['some warn'],
        voteBreakdown: {},
      });

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(result.verdict).toBe('WARN');
    });

    it('propagates BLOCK from consensus', async () => {
      mockConsensusRun.mockReturnValue({
        verdict: 'BLOCK',
        confidence: 1.0,
        reasons: ['blocked'],
        voteBreakdown: {},
      });

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(result.verdict).toBe('BLOCK');
    });

    it('includes pipelineMs timing', async () => {
      mockConsensusRun.mockReturnValue({
        verdict: 'PASS',
        confidence: 1.0,
        reasons: [],
        voteBreakdown: {},
      });

      const result = await pipeline.run(baseInput, { studioEnabled: true });

      expect(typeof result.pipelineMs).toBe('number');
      expect(result.pipelineMs).toBeGreaterThanOrEqual(0);
    });
  });

  describe('default options', () => {
    it('defaults studioEnabled to false when options omitted', async () => {
      mockL1Run.mockResolvedValue(passResult());
      mockL5Run.mockResolvedValue(passResult({ reasons: ['new artifact'] }));

      await pipeline.run(baseInput);

      expect(mockL2Run).not.toHaveBeenCalled();
    });
  });
});
