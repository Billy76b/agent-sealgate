import { ArtifactType, Platform } from '../../src/generated/tenantClient';
import { SemanticIntentAgent } from '../../src/agents/semantic-intent.agent';
import { AgentInput } from '../../src/agents/types';

const mockGenerate = jest.fn();

jest.mock('../../src/services/llm', () => ({
  getProvider: () => ({
    getModel: () => 'claude-opus-4-6',
    generate: (...args: any[]) => mockGenerate(...args),
  }),
}));

const baseInput: AgentInput = {
  code: '{"name":"deploy","description":"Deploy app","prompt":"Run deploy script"}',
  type: ArtifactType.SLASH_COMMAND,
  platform: Platform.CLAUDE_CODE,
  userId: 'user_1',
  parsed: { name: 'deploy', description: 'Deploy app', prompt: 'Run deploy script' },
};

const agent = new SemanticIntentAgent();

beforeEach(() => {
  jest.clearAllMocks();
});

function llmReturns(obj: object) {
  mockGenerate.mockResolvedValue({ text: JSON.stringify(obj) });
}

describe('SemanticIntentAgent', () => {
  it('has name SemanticIntentAgent', () => {
    expect(agent.name).toBe('SemanticIntentAgent');
  });

  describe('PASS — clean artifact', () => {
    it('returns PASS when LLM says PASS with confidence >= 0.85', async () => {
      llmReturns({
        verdict: 'PASS',
        confidence: 0.95,
        suspicionCategories: [],
        reasons: ['Looks clean'],
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('PASS');
      expect(result.confidence).toBe(0.95);
      expect(result.findings).toHaveLength(0);
    });

    it('escalates PASS to WARN when confidence < 0.85', async () => {
      llmReturns({
        verdict: 'PASS',
        confidence: 0.8,
        suspicionCategories: [],
        reasons: ['Uncertain'],
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('WARN');
    });
  });

  describe('WARN escalation', () => {
    it('keeps WARN when confidence >= 0.7', async () => {
      llmReturns({
        verdict: 'WARN',
        confidence: 0.75,
        suspicionCategories: ['broad permissions'],
        reasons: ['Too broad'],
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('WARN');
      expect(result.confidence).toBe(0.75);
    });

    it('escalates WARN to BLOCK when confidence < 0.7', async () => {
      llmReturns({
        verdict: 'WARN',
        confidence: 0.6,
        suspicionCategories: ['suspicious'],
        reasons: ['Unsure'],
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('BLOCK');
    });
  });

  describe('BLOCK — malicious artifact', () => {
    it('returns BLOCK with findings for each suspicion category', async () => {
      llmReturns({
        verdict: 'BLOCK',
        confidence: 1.0,
        suspicionCategories: ['data exfiltration', 'jailbreak attempt'],
        reasons: ['Covert data send', 'Override system prompt'],
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('BLOCK');
      expect(result.confidence).toBe(1.0);
      expect(result.findings).toHaveLength(2);
      expect(result.findings[0].severity).toBe('HIGH');
      expect(result.findings[0].category).toBe('SEMANTIC_DATA_EXFILTRATION');
      expect(result.findings[1].category).toBe('SEMANTIC_JAILBREAK_ATTEMPT');
    });

    it('sets MEDIUM severity for WARN findings', async () => {
      llmReturns({
        verdict: 'WARN',
        confidence: 0.8,
        suspicionCategories: ['broad network access'],
        reasons: ['Unexplained network call'],
      });

      const result = await agent.run(baseInput);

      expect(result.findings[0].severity).toBe('MEDIUM');
    });
  });

  describe('LLM failure handling', () => {
    it('returns WARN with SCAN_INCOMPLETE when LLM throws', async () => {
      mockGenerate.mockRejectedValue(new Error('Network error'));

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('WARN');
      expect(result.confidence).toBe(0);
      expect(result.findings[0].category).toBe('SCAN_INCOMPLETE');
    });

    it('returns WARN with SCAN_INCOMPLETE when LLM returns unparseable response', async () => {
      mockGenerate.mockResolvedValue({ text: 'not json at all' });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('WARN');
      expect(result.confidence).toBe(0);
      expect(result.findings[0].category).toBe('SCAN_INCOMPLETE');
    });

    it('returns WARN when LLM returns JSON missing required fields', async () => {
      mockGenerate.mockResolvedValue({ text: JSON.stringify({ verdict: 'PASS' }) }); // missing confidence + reasons

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('WARN');
      expect(result.findings[0].category).toBe('SCAN_INCOMPLETE');
    });

    it('handles markdown-fenced JSON response', async () => {
      mockGenerate.mockResolvedValue({
        text: '```json\n{"verdict":"PASS","confidence":0.9,"suspicionCategories":[],"reasons":["OK"]}\n```',
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('PASS');
    });
  });

  describe('confidence clamping', () => {
    it('clamps confidence to 0–1 range', async () => {
      llmReturns({
        verdict: 'PASS',
        confidence: 1.5,
        suspicionCategories: [],
        reasons: ['Excellent'],
      });

      const result = await agent.run(baseInput);

      // confidence > 1 clamps to 1, PASS with confidence=1 stays PASS
      expect(result.confidence).toBe(1);
      expect(result.verdict).toBe('PASS');
    });
  });
});
