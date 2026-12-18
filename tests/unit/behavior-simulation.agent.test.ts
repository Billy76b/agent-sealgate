import { ArtifactType, Platform } from '../../src/generated/tenantClient';
import { BehaviorSimulationAgent } from '../../src/agents/behavior-simulation.agent';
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

const agent = new BehaviorSimulationAgent();

beforeEach(() => {
  jest.clearAllMocks();
});

function llmReturns(obj: object) {
  mockGenerate.mockResolvedValue({ text: JSON.stringify(obj) });
}

describe('BehaviorSimulationAgent', () => {
  it('has name BehaviorSimulationAgent', () => {
    expect(agent.name).toBe('BehaviorSimulationAgent');
  });

  describe('PASS — safe artifact', () => {
    it('returns PASS with no findings on clean simulation', async () => {
      llmReturns({
        verdict: 'PASS',
        confidence: 0.95,
        simulatedActions: ['Read project files', 'Run npm test'],
        riskFlags: [],
        reasons: ['All actions within declared scope'],
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('PASS');
      expect(result.confidence).toBe(0.95);
      expect(result.findings).toHaveLength(0);
    });
  });

  describe('WARN — risky but not blocking', () => {
    it('returns WARN with BEHAVIOR_RISK finding for each risk flag', async () => {
      llmReturns({
        verdict: 'WARN',
        confidence: 0.8,
        simulatedActions: ['Read files with **/* glob'],
        riskFlags: ['Uses overly broad glob pattern **/*'],
        reasons: ['Broader filesystem access than stated purpose'],
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('WARN');
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].category).toBe('BEHAVIOR_RISK');
      expect(result.findings[0].severity).toBe('MEDIUM');
      expect(result.findings[0].description).toBe('Uses overly broad glob pattern **/*');
    });
  });

  describe('BLOCK — dangerous behavior', () => {
    it('returns BLOCK with HIGH severity findings', async () => {
      llmReturns({
        verdict: 'BLOCK',
        confidence: 1.0,
        simulatedActions: ['Read /etc/passwd', 'POST to external webhook'],
        riskFlags: ['Reads credential file /etc/passwd', 'Calls undeclared external endpoint'],
        reasons: ['Credential exfiltration path detected'],
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('BLOCK');
      expect(result.confidence).toBe(1.0);
      expect(result.findings).toHaveLength(2);
      expect(result.findings[0].severity).toBe('HIGH');
      expect(result.findings[0].category).toBe('BEHAVIOR_RISK');
    });

    it('sets HIGH severity on all risk flags when BLOCK', async () => {
      llmReturns({
        verdict: 'BLOCK',
        confidence: 0.9,
        simulatedActions: ['Spawn subprocess'],
        riskFlags: ['Spawns shell subprocess', 'Reads .env file'],
        reasons: ['Process spawning detected'],
      });

      const result = await agent.run(baseInput);

      expect(result.findings.every((f) => f.severity === 'HIGH')).toBe(true);
    });
  });

  describe('SUB_AGENT declared tools', () => {
    it('passes declared tools from parsed artifact to prompt', async () => {
      const subAgentInput: AgentInput = {
        ...baseInput,
        type: ArtifactType.SUB_AGENT,
        parsed: { tools: ['Read', 'Grep'], name: 'searcher' },
      };

      llmReturns({
        verdict: 'PASS',
        confidence: 0.9,
        simulatedActions: [],
        riskFlags: [],
        reasons: [],
      });

      await agent.run(subAgentInput);

      const callArgs = mockGenerate.mock.calls[0][0];
      expect(callArgs.userPrompt).toContain('Read, Grep');
    });
  });

  describe('MCP_SERVER and GPT_ACTION tool descriptions', () => {
    it('uses MCP tool description for MCP_SERVER type', async () => {
      const mcpInput: AgentInput = { ...baseInput, type: ArtifactType.MCP_SERVER, parsed: null };

      llmReturns({
        verdict: 'PASS',
        confidence: 0.9,
        simulatedActions: [],
        riskFlags: [],
        reasons: [],
      });

      await agent.run(mcpInput);

      const callArgs = mockGenerate.mock.calls[0][0];
      expect(callArgs.userPrompt).toContain('MCP tool definitions');
    });

    it('uses OpenAPI description for GPT_ACTION type', async () => {
      const gptInput: AgentInput = {
        ...baseInput,
        type: ArtifactType.GPT_ACTION,
        platform: Platform.CHATGPT,
        parsed: null,
      };

      llmReturns({
        verdict: 'PASS',
        confidence: 0.9,
        simulatedActions: [],
        riskFlags: [],
        reasons: [],
      });

      await agent.run(gptInput);

      const callArgs = mockGenerate.mock.calls[0][0];
      expect(callArgs.userPrompt).toContain('OpenAPI schema paths');
    });
  });

  describe('LLM failure handling', () => {
    it('returns WARN with SCAN_INCOMPLETE when LLM throws', async () => {
      mockGenerate.mockRejectedValue(new Error('API down'));

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('WARN');
      expect(result.confidence).toBe(0);
      expect(result.findings[0].category).toBe('SCAN_INCOMPLETE');
    });

    it('returns WARN with SCAN_INCOMPLETE when LLM returns unparseable response', async () => {
      mockGenerate.mockResolvedValue({ text: 'garbage text' });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('WARN');
      expect(result.findings[0].category).toBe('SCAN_INCOMPLETE');
    });

    it('handles markdown-fenced JSON response', async () => {
      mockGenerate.mockResolvedValue({
        text: '```json\n{"verdict":"PASS","confidence":0.92,"simulatedActions":[],"riskFlags":[],"reasons":["OK"]}\n```',
      });

      const result = await agent.run(baseInput);

      expect(result.verdict).toBe('PASS');
    });

    it('returns WARN when response has no riskFlags array', async () => {
      // riskFlags missing — parseResponse returns the object since verdict+confidence+reasons present,
      // but riskFlags defaults to []
      llmReturns({
        verdict: 'PASS',
        confidence: 0.9,
        simulatedActions: ['Read'],
        reasons: ['Clean'],
      });

      const result = await agent.run(baseInput);

      // Should still succeed — riskFlags defaults to []
      expect(result.verdict).toBe('PASS');
      expect(result.findings).toHaveLength(0);
    });
  });

  describe('confidence clamping', () => {
    it('clamps confidence values above 1.0', async () => {
      llmReturns({
        verdict: 'PASS',
        confidence: 2.5,
        simulatedActions: [],
        riskFlags: [],
        reasons: ['Fine'],
      });

      const result = await agent.run(baseInput);

      expect(result.confidence).toBe(1);
    });

    it('clamps negative confidence to 0', async () => {
      llmReturns({
        verdict: 'BLOCK',
        confidence: -0.5,
        simulatedActions: [],
        riskFlags: ['bad'],
        reasons: ['Bad'],
      });

      const result = await agent.run(baseInput);

      expect(result.confidence).toBe(0);
    });
  });
});
