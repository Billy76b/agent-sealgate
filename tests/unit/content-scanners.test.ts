/**
 * The four optional third-party content scanners. Each must:
 *   - skip cleanly (PASS) when its key is not set, so the app runs with none
 *   - never block on an API error, bad response, timeout or network failure
 *   - block or warn on the provider's positive answers
 * fetch is mocked, so no request leaves the machine.
 */
import { ArtifactType } from '../../src/generated/tenantClient';
import { AgentInput } from '../../src/agents/types';
import { VirusTotalAgent } from '../../src/agents/virusTotal.agent';
import { LakeraAgent } from '../../src/agents/lakera.agent';
import { OpenAIModerationAgent } from '../../src/agents/openaiModeration.agent';
import { AzurePromptShieldAgent } from '../../src/agents/azurePromptShield.agent';

const input: AgentInput = {
  code: '{"name":"x","description":"y","prompt":"z"}',
  type: ArtifactType.SLASH_COMMAND,
  platform: 'CLAUDE_CODE',
} as AgentInput;

const KEYS = [
  'VIRUSTOTAL_API_KEY',
  'LAKERA_API_KEY',
  'OPENAI_API_KEY',
  'AZURE_CONTENT_SAFETY_KEY',
  'AZURE_CONTENT_SAFETY_ENDPOINT',
];

const realFetch = global.fetch;
let fetchMock: jest.Mock;

function respond(status: number, body?: unknown) {
  fetchMock.mockResolvedValueOnce({
    status,
    ok: status >= 200 && status < 300,
    json: async () => body,
  });
}

function abortError() {
  const e = new Error('aborted');
  e.name = 'AbortError';
  return e;
}

beforeEach(() => {
  fetchMock = jest.fn();
  global.fetch = fetchMock as unknown as typeof fetch;
  for (const k of KEYS) delete process.env[k];
});

afterAll(() => {
  global.fetch = realFetch;
  for (const k of KEYS) delete process.env[k];
});

describe('VirusTotalAgent', () => {
  const agent = new VirusTotalAgent();
  beforeEach(() => {
    process.env.VIRUSTOTAL_API_KEY = 'vt-key';
  });

  it('skips without a key and makes no request', async () => {
    delete process.env.VIRUSTOTAL_API_KEY;
    const r = await agent.run(input);
    expect(r.verdict).toBe('PASS');
    expect(r.reasons[0]).toMatch(/not configured/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('passes an unknown hash (404)', async () => {
    respond(404);
    const r = await agent.run(input);
    expect(r).toMatchObject({ verdict: 'PASS', confidence: 1 });
    expect(r.reasons[0]).toMatch(/no prior record/);
  });

  it('passes with low confidence on other HTTP errors', async () => {
    respond(500);
    expect(await agent.run(input)).toMatchObject({ verdict: 'PASS', confidence: 0.5 });
  });

  it('passes with low confidence on an unexpected body', async () => {
    respond(200, { data: {} });
    const r = await agent.run(input);
    expect(r.reasons[0]).toMatch(/unexpected response/);
  });

  it('blocks a hash engines call malicious, naming them', async () => {
    respond(200, {
      data: {
        attributes: {
          last_analysis_stats: { malicious: 2, suspicious: 0, undetected: 50, harmless: 3 },
          last_analysis_results: {
            a: { category: 'malicious', engine_name: 'EngineA' },
            b: { category: 'harmless', engine_name: 'EngineB' },
            c: { category: 'malicious', engine_name: 'EngineC' },
          },
        },
      },
    });
    const r = await agent.run(input);
    expect(r.verdict).toBe('BLOCK');
    expect(r.findings[0].description).toContain('EngineA, EngineC');
    expect(r.findings[0].description).toContain('2/55');
  });

  it('blocks malicious without per-engine results', async () => {
    respond(200, { data: { attributes: { last_analysis_stats: { malicious: 1 } } } });
    const r = await agent.run(input);
    expect(r.verdict).toBe('BLOCK');
    expect(r.findings[0].description).toContain('unknown engines');
  });

  it('warns on suspicious', async () => {
    respond(200, {
      data: { attributes: { last_analysis_stats: { suspicious: 1, undetected: 10 } } },
    });
    expect((await agent.run(input)).verdict).toBe('WARN');
  });

  it('passes a clean hash', async () => {
    respond(200, { data: { attributes: { last_analysis_stats: { harmless: 5 } } } });
    const r = await agent.run(input);
    expect(r.verdict).toBe('PASS');
    expect(r.reasons[0]).toMatch(/0\/5 detections/);
  });

  it('passes on timeout and on network errors', async () => {
    fetchMock.mockRejectedValueOnce(abortError());
    expect((await agent.run(input)).reasons[0]).toMatch(/timed out/);
    fetchMock.mockRejectedValueOnce(new Error('ECONNRESET'));
    expect((await agent.run(input)).reasons[0]).toMatch(/network error/);
  });
});

describe('LakeraAgent', () => {
  const agent = new LakeraAgent();
  beforeEach(() => {
    process.env.LAKERA_API_KEY = 'lk-key';
  });

  it('skips without a key', async () => {
    delete process.env.LAKERA_API_KEY;
    expect((await agent.run(input)).reasons[0]).toMatch(/not configured/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sends the code and passes when not flagged', async () => {
    respond(200, { results: [{ flagged: false }] });
    const r = await agent.run(input);
    expect(r).toMatchObject({ verdict: 'PASS', confidence: 1 });
    const [, init] = fetchMock.mock.calls[0];
    expect(JSON.parse(init.body).messages[0].content).toBe(input.code);
    expect(init.headers.Authorization).toBe('Bearer lk-key');
  });

  it('blocks prompt injection and jailbreaks', async () => {
    respond(200, {
      results: [{ flagged: true, categories: { prompt_injection: true, pii: false } }],
    });
    const r = await agent.run(input);
    expect(r.verdict).toBe('BLOCK');
    expect(r.findings[0].description).toContain('prompt_injection');
  });

  it('warns on other flagged categories, and on flags with no category', async () => {
    respond(200, { results: [{ flagged: true, categories: { pii: true } }] });
    expect((await agent.run(input)).verdict).toBe('WARN');
    respond(200, { results: [{ flagged: true }] });
    const r = await agent.run(input);
    expect(r.verdict).toBe('WARN');
    expect(r.findings[0].description).toContain('policy violation');
  });

  it('degrades on HTTP errors, bad bodies, timeouts and network errors', async () => {
    respond(503);
    expect((await agent.run(input)).reasons[0]).toMatch(/HTTP 503/);
    respond(200, {});
    expect((await agent.run(input)).reasons[0]).toMatch(/unexpected response/);
    fetchMock.mockRejectedValueOnce(abortError());
    expect((await agent.run(input)).reasons[0]).toMatch(/timed out/);
    fetchMock.mockRejectedValueOnce(new Error('down'));
    expect((await agent.run(input)).reasons[0]).toMatch(/network error/);
  });
});

describe('OpenAIModerationAgent', () => {
  const agent = new OpenAIModerationAgent();
  beforeEach(() => {
    process.env.OPENAI_API_KEY = 'oa-key';
  });

  it('skips without a key', async () => {
    delete process.env.OPENAI_API_KEY;
    expect((await agent.run(input)).reasons[0]).toMatch(/not configured/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('passes unflagged content', async () => {
    respond(200, { results: [{ flagged: false, categories: {}, category_scores: {} }] });
    expect(await agent.run(input)).toMatchObject({ verdict: 'PASS', confidence: 1 });
  });

  it('blocks the serious categories', async () => {
    respond(200, {
      results: [
        {
          flagged: true,
          categories: { 'violence/graphic': true, harassment: true, hate: false },
          category_scores: { 'violence/graphic': 0.91 },
        },
      ],
    });
    const r = await agent.run(input);
    expect(r.verdict).toBe('BLOCK');
    expect(r.findings).toHaveLength(2);
    expect(r.findings[0]).toMatchObject({ severity: 'HIGH' });
    expect(r.findings[1].description).toContain('score: 0.000');
  });

  it('warns on the milder categories', async () => {
    respond(200, {
      results: [
        { flagged: true, categories: { harassment: true }, category_scores: { harassment: 0.6 } },
      ],
    });
    const r = await agent.run(input);
    expect(r.verdict).toBe('WARN');
    expect(r.findings[0].severity).toBe('MEDIUM');
  });

  it('degrades on HTTP errors, bad bodies, timeouts and network errors', async () => {
    respond(429);
    expect((await agent.run(input)).reasons[0]).toMatch(/HTTP 429/);
    respond(200, { results: [] });
    expect((await agent.run(input)).reasons[0]).toMatch(/unexpected response/);
    fetchMock.mockRejectedValueOnce(abortError());
    expect((await agent.run(input)).reasons[0]).toMatch(/timed out/);
    fetchMock.mockRejectedValueOnce(new Error('down'));
    expect((await agent.run(input)).reasons[0]).toMatch(/network error/);
  });
});

describe('AzurePromptShieldAgent', () => {
  const agent = new AzurePromptShieldAgent();
  beforeEach(() => {
    process.env.AZURE_CONTENT_SAFETY_KEY = 'az-key';
    process.env.AZURE_CONTENT_SAFETY_ENDPOINT = 'https://example.cognitiveservices.azure.com/';
  });

  it('skips without a key or without an endpoint', async () => {
    delete process.env.AZURE_CONTENT_SAFETY_KEY;
    expect((await agent.run(input)).reasons[0]).toMatch(/not configured/);
    process.env.AZURE_CONTENT_SAFETY_KEY = 'az-key';
    delete process.env.AZURE_CONTENT_SAFETY_ENDPOINT;
    expect((await agent.run(input)).reasons[0]).toMatch(/not configured/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('calls the endpoint without a doubled slash and passes clean content', async () => {
    respond(200, {
      documentsAnalysis: [{ attackDetected: false }],
      userPromptAnalysis: { attackDetected: false },
    });
    expect((await agent.run(input)).verdict).toBe('PASS');
    expect(fetchMock.mock.calls[0][0]).toBe(
      'https://example.cognitiveservices.azure.com/contentsafety/text:shieldPrompt?api-version=2024-02-15-preview'
    );
  });

  it('passes when the body has neither analysis', async () => {
    respond(200, {});
    expect((await agent.run(input)).verdict).toBe('PASS');
  });

  it('blocks document and prompt attacks', async () => {
    respond(200, { documentsAnalysis: [{ attackDetected: true }] });
    expect((await agent.run(input)).findings[0].description).toContain('document injection');
    respond(200, { userPromptAnalysis: { attackDetected: true } });
    const r = await agent.run(input);
    expect(r.verdict).toBe('BLOCK');
    expect(r.findings[0].description).toContain('prompt injection');
  });

  it('degrades on HTTP errors, timeouts and network errors', async () => {
    respond(401);
    expect((await agent.run(input)).reasons[0]).toMatch(/HTTP 401/);
    fetchMock.mockRejectedValueOnce(abortError());
    expect((await agent.run(input)).reasons[0]).toMatch(/timed out/);
    fetchMock.mockRejectedValueOnce(new Error('down'));
    expect((await agent.run(input)).reasons[0]).toMatch(/network error/);
  });
});
