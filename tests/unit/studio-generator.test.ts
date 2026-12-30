// Studio pipeline and artifact generator with the model provider, review and
// mint steps mocked.

const providerGenerate = jest.fn();
jest.mock('../../src/services/llm', () => ({
  getProvider: jest.fn(() => ({
    name: 'anthropic',
    getModel: () => 'test-model',
    generate: providerGenerate,
  })),
}));

const review = jest.fn();
jest.mock('../../src/services/review.service', () => ({
  reviewService: { review: (...a: unknown[]) => review(...a) },
}));
const mint = jest.fn();
jest.mock('../../src/services/mint.service', () => ({
  mintService: { mint: (...a: unknown[]) => mint(...a) },
}));

import { ArtifactType } from '../../src/generated/tenantClient';
import { GeneratorService } from '../../src/services/generator.service';
import { StudioService } from '../../src/services/studio.service';
import { AppError } from '../../src/middleware/errorHandler';

const savedKey = process.env.PROVENANCE_HMAC_KEY;

function reply(text: string) {
  return { text, inputTokens: 2, outputTokens: 3, model: 'test-model' };
}

beforeEach(() => {
  jest.clearAllMocks();
  jest.spyOn(console, 'error').mockImplementation(() => undefined);
});

afterEach(() => {
  (console.error as jest.Mock).mockRestore();
  if (savedKey === undefined) delete process.env.PROVENANCE_HMAC_KEY;
  else process.env.PROVENANCE_HMAC_KEY = savedKey;
});

describe('GeneratorService', () => {
  const gen = new GeneratorService();

  // INSTRUCTIONS, RULE and OTHER can be sealed but not generated
  const generated = Object.values(ArtifactType).filter(
    (t) => !['INSTRUCTIONS', 'RULE', 'OTHER'].includes(t)
  );
  it.each(generated)('generates a %s with provenance', async (type) => {
    delete process.env.PROVENANCE_HMAC_KEY;
    providerGenerate.mockResolvedValue(reply('{"name":"x"}'));
    const r = await gen.generate(type as ArtifactType, 'do a thing');
    const parsed = JSON.parse(r.code);
    expect(parsed._provenance).toMatchObject({
      generated_by: 'sealgate',
      provider: 'anthropic',
      model: 'test-model',
    });
    expect(parsed._provenance._hmac).toBeUndefined();
    expect(r.tokensUsed).toBe(5);
  });

  it('strips code fences and signs provenance when a key is set', async () => {
    process.env.PROVENANCE_HMAC_KEY = 'k';
    providerGenerate.mockResolvedValueOnce(reply('```json\n{"a":1}\n```'));
    const r1 = await gen.generate(ArtifactType.SKILL, 'p', 'openai');
    expect(JSON.parse(r1.code)._provenance._hmac).toMatch(/^[0-9a-f]{64}$/);
    providerGenerate.mockResolvedValueOnce(reply('```\n{"a":2}\n```'));
    const r2 = await gen.generate(ArtifactType.SKILL, 'p');
    expect(JSON.parse(r2.code).a).toBe(2);
  });

  it('rejects an unknown type', async () => {
    await expect(gen.generate('NOPE' as ArtifactType, 'p')).rejects.toMatchObject({
      statusCode: 400,
    });
  });

  it('rejects a reply that is not JSON', async () => {
    providerGenerate.mockResolvedValue(reply('not json'));
    await expect(gen.generate(ArtifactType.SKILL, 'p')).rejects.toMatchObject({
      statusCode: 500,
      message: 'Generated artifact is not valid JSON',
    });
  });

  it('wraps provider errors', async () => {
    providerGenerate.mockRejectedValue(new Error('network'));
    await expect(gen.generate(ArtifactType.SKILL, 'p')).rejects.toMatchObject({
      statusCode: 500,
      message: 'Failed to generate artifact. Please try again.',
    });
  });
});

describe('StudioService', () => {
  const studio = new StudioService();
  const db = {} as never;
  const scanSummary = {
    l1Verdict: 'PASS',
    l2Verdict: 'PASS',
    l3Verdict: 'PASS',
    l4Verdict: 'PASS',
    l5Verdict: 'PASS',
    finalVerdict: 'PASS',
    pipelineMs: 12,
  };

  beforeEach(() => {
    review.mockResolvedValue({
      recordId: 'rev_1',
      result: { status: 'PASSED', summary: 'ok', findings: [] },
      scanSummary,
    });
    mint.mockResolvedValue({ artifactId: 'art_1', signature: 'sig' });
  });

  function generations(...texts: string[]) {
    for (const t of texts) providerGenerate.mockResolvedValueOnce(reply(t));
  }

  it.each([
    [ArtifactType.SKILL, 'CLAUDE_CODE'],
    [ArtifactType.SLASH_COMMAND, 'CLAUDE_CODE'],
    [ArtifactType.SUB_AGENT, 'CLAUDE_CODE'],
    [ArtifactType.MCP_SERVER, 'CLAUDE_CODE'],
    [ArtifactType.GPT_INSTRUCTIONS, 'CHATGPT'],
    [ArtifactType.GPT_ACTION, 'CHATGPT'],
    [ArtifactType.GEMINI_EXTENSION, 'GEMINI'],
    [ArtifactType.GEMINI_PROMPT, 'GEMINI'],
  ])('reviews a %s on the %s platform and mints it', async (type, platform) => {
    generations('{"a":1}', '{"issues":[],"correctedCode":null}');
    const r = await studio.generateAndMint(db, { userId: 'u', type, prompt: 'p', label: 'L' });
    expect(review.mock.calls[0][1]).toMatchObject({ platform, studioEnabled: true });
    expect(r).toMatchObject({
      artifactId: 'art_1',
      studioReviewed: true,
      selfCritiqueApplied: false,
    });
    expect(r.verificationUrl).toMatch(/\/verify\/art_1$/);
    expect(r.securityReport.pipelineMs).toBe(12);
  });

  it('uses the corrected code from the self-check', async () => {
    generations('{"a":1}', '```json\n{"issues":["too broad"],"correctedCode":"{\\"a\\":2}"}\n```');
    const r = await studio.generateAndMint(db, {
      userId: 'u',
      type: ArtifactType.SKILL,
      prompt: 'p',
      provider: 'anthropic',
    });
    expect(r.selfCritiqueApplied).toBe(true);
    expect(review.mock.calls[0][1].code).toBe('{"a":2}');
  });

  it('keeps the original when the correction is broken JSON', async () => {
    generations('{"a":1}', '{"issues":"bad shape","correctedCode":"{broken"}');
    const r = await studio.generateAndMint(db, {
      userId: 'u',
      type: ArtifactType.SKILL,
      prompt: 'p',
    });
    expect(r.selfCritiqueApplied).toBe(false);
    expect(JSON.parse(review.mock.calls[0][1].code).a).toBe(1);
  });

  it('carries on when the self-check reply is not JSON', async () => {
    generations('{"a":1}', 'I could not review this');
    const r = await studio.generateAndMint(db, {
      userId: 'u',
      type: ArtifactType.SKILL,
      prompt: 'p',
    });
    expect(r.selfCritiqueApplied).toBe(false);
  });

  it('refuses to mint when the review fails', async () => {
    generations('{"a":1}', '{"issues":[],"correctedCode":null}');
    review.mockResolvedValue({
      recordId: 'rev_2',
      result: { status: 'FAILED', summary: 'blocked', findings: [] },
      scanSummary,
    });
    const err = await studio
      .generateAndMint(db, { userId: 'u', type: ArtifactType.SKILL, prompt: 'p' })
      .catch((e) => e);
    expect(err).toBeInstanceOf(AppError);
    expect(err.statusCode).toBe(422);
    expect(mint).not.toHaveBeenCalled();
  });
});
