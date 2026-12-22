// Unit tests for the LLM provider wrappers. Every SDK is mocked, so no keys
// or network are needed.

const anthropicCreate = jest.fn();
const openaiCreate = jest.fn();
const mistralComplete = jest.fn();
const googleGenerate = jest.fn();
const googleGetModel = jest.fn(() => ({ generateContent: googleGenerate }));

jest.mock('@anthropic-ai/sdk', () => ({
  __esModule: true,
  default: jest.fn().mockImplementation(() => ({ messages: { create: anthropicCreate } })),
}));
jest.mock('openai', () => ({
  __esModule: true,
  default: jest.fn().mockImplementation(() => ({
    chat: { completions: { create: openaiCreate } },
  })),
}));
jest.mock('@mistralai/mistralai', () => ({
  Mistral: jest.fn().mockImplementation(() => ({ chat: { complete: mistralComplete } })),
}));
jest.mock('@google/generative-ai', () => ({
  GoogleGenerativeAI: jest.fn().mockImplementation(() => ({
    getGenerativeModel: googleGetModel,
  })),
}));

import { AnthropicProvider } from '../../src/services/llm/anthropic.provider';
import { OpenAIProvider } from '../../src/services/llm/openai.provider';
import { MistralProvider, loadMistral } from '../../src/services/llm/mistral.provider';
import { GoogleProvider } from '../../src/services/llm/google.provider';
import { AppError } from '../../src/middleware/errorHandler';

const KEYS = ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'MISTRAL_API_KEY', 'GOOGLE_API_KEY'];
const saved: Record<string, string | undefined> = {};

const baseRequest = { model: 'm', systemPrompt: 'sys', userPrompt: 'hi' };

beforeEach(() => {
  jest.clearAllMocks();
  for (const k of KEYS) {
    saved[k] = process.env[k];
    process.env[k] = 'test-key';
  }
});

afterEach(() => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

describe('AnthropicProvider', () => {
  it('requires an API key', () => {
    delete process.env.ANTHROPIC_API_KEY;
    expect(() => new AnthropicProvider()).toThrow(/ANTHROPIC_API_KEY/);
  });

  it('defaults to a current model id', () => {
    expect(new AnthropicProvider().getModel()).toBe(
      process.env.ANTHROPIC_MODEL || 'claude-opus-5-5'
    );
  });

  it('returns the first text block and skips thinking blocks', async () => {
    anthropicCreate.mockResolvedValue({
      content: [
        { type: 'thinking', thinking: '' },
        { type: 'text', text: 'hello' },
      ],
      usage: { input_tokens: 3, output_tokens: 5 },
      model: 'claude-opus-5-5',
    });
    const res = await new AnthropicProvider().generate({ ...baseRequest, temperature: 0.2 });
    expect(res).toEqual({
      text: 'hello',
      inputTokens: 3,
      outputTokens: 5,
      model: 'claude-opus-5-5',
    });
    const args = anthropicCreate.mock.calls[0][0];
    expect(args.temperature).toBeUndefined();
    expect(args.max_tokens).toBe(16000);
    expect(args.system).toBe('sys');
  });

  it('keeps room for thinking when a small max is asked for', async () => {
    anthropicCreate.mockResolvedValue({
      content: [{ type: 'text', text: 'x' }],
      usage: { input_tokens: 1, output_tokens: 1 },
      model: 'm',
    });
    await new AnthropicProvider().generate({ ...baseRequest, maxTokens: 512 });
    expect(anthropicCreate.mock.calls[0][0].max_tokens).toBe(4096);
  });

  it('fails cleanly when no text block comes back', async () => {
    anthropicCreate.mockResolvedValue({
      content: [{ type: 'tool_use', id: 't', name: 'x', input: {} }],
      usage: { input_tokens: 1, output_tokens: 1 },
      model: 'm',
    });
    await expect(new AnthropicProvider().generate(baseRequest)).rejects.toBeInstanceOf(AppError);
  });
});

describe('OpenAIProvider', () => {
  it('requires an API key', () => {
    delete process.env.OPENAI_API_KEY;
    expect(() => new OpenAIProvider()).toThrow(/OPENAI_API_KEY/);
  });

  it('maps the reply and usage', async () => {
    openaiCreate.mockResolvedValue({
      choices: [{ message: { content: 'ok' } }],
      usage: { prompt_tokens: 2, completion_tokens: 4 },
      model: 'gpt',
    });
    const p = new OpenAIProvider();
    expect(typeof p.getModel()).toBe('string');
    const res = await p.generate({ ...baseRequest, maxTokens: 10, temperature: 0.1 });
    expect(res).toEqual({ text: 'ok', inputTokens: 2, outputTokens: 4, model: 'gpt' });
    expect(openaiCreate.mock.calls[0][0]).toMatchObject({ max_tokens: 10, temperature: 0.1 });
  });

  it('handles an empty reply with no usage', async () => {
    openaiCreate.mockResolvedValue({ choices: [], model: 'gpt' });
    const res = await new OpenAIProvider().generate(baseRequest);
    expect(res).toEqual({ text: '', inputTokens: 0, outputTokens: 0, model: 'gpt' });
    expect(openaiCreate.mock.calls[0][0]).toMatchObject({ max_tokens: 4096, temperature: 0.7 });
  });
});

describe('MistralProvider', () => {
  it('requires an API key', () => {
    delete process.env.MISTRAL_API_KEY;
    expect(() => new MistralProvider()).toThrow(/MISTRAL_API_KEY/);
  });

  it('maps a string reply and usage', async () => {
    mistralComplete.mockResolvedValue({
      choices: [{ message: { content: 'bonjour' } }],
      usage: { promptTokens: 7, completionTokens: 8 },
    });
    const p = new MistralProvider();
    expect(typeof p.getModel()).toBe('string');
    const res = await p.generate({ ...baseRequest, maxTokens: 20, temperature: 0 });
    expect(res).toEqual({ text: 'bonjour', inputTokens: 7, outputTokens: 8, model: 'm' });
  });

  it('returns empty text for non-string content and no usage', async () => {
    mistralComplete.mockResolvedValue({ choices: [{ message: { content: [{ type: 'text' }] } }] });
    const res = await new MistralProvider().generate(baseRequest);
    expect(res).toEqual({ text: '', inputTokens: 0, outputTokens: 0, model: 'm' });
  });

  it('loads the SDK with a dynamic import where require() of an ES module is refused', async () => {
    const sdk = { Mistral: jest.fn() } as never;
    const refused = () => {
      throw Object.assign(new Error('require() of ES Module'), { code: 'ERR_REQUIRE_ESM' });
    };
    const importer = jest.fn().mockResolvedValue(sdk);
    await expect(loadMistral(refused, importer)).resolves.toBe(sdk);
    expect(importer).toHaveBeenCalledWith('@mistralai/mistralai');
    await expect(loadMistral(() => sdk, importer)).resolves.toBe(sdk);
    const other = () => {
      throw new Error('missing');
    };
    await expect(loadMistral(other, importer)).rejects.toThrow('missing');
  });
});

describe('GoogleProvider', () => {
  it('requires an API key', () => {
    delete process.env.GOOGLE_API_KEY;
    expect(() => new GoogleProvider()).toThrow(/GOOGLE_API_KEY/);
  });

  it('maps the reply and usage', async () => {
    googleGenerate.mockResolvedValue({
      response: {
        text: () => 'hola',
        usageMetadata: { promptTokenCount: 1, candidatesTokenCount: 2 },
      },
    });
    const p = new GoogleProvider();
    expect(typeof p.getModel()).toBe('string');
    const res = await p.generate({ ...baseRequest, maxTokens: 30, temperature: 0.5 });
    expect(res).toEqual({ text: 'hola', inputTokens: 1, outputTokens: 2, model: 'm' });
    expect(googleGetModel).toHaveBeenCalledWith({ model: 'm', systemInstruction: 'sys' });
  });

  it('defaults usage to zero', async () => {
    googleGenerate.mockResolvedValue({ response: { text: () => 'x' } });
    const res = await new GoogleProvider().generate(baseRequest);
    expect(res.inputTokens).toBe(0);
    expect(res.outputTokens).toBe(0);
  });
});

describe('getProvider', () => {
  it('builds each provider once and reuses it', () => {
    jest.isolateModules(() => {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const { getProvider } = require('../../src/services/llm');
      const a = getProvider();
      expect(a.name).toBe('anthropic');
      expect(getProvider('anthropic')).toBe(a);
      expect(getProvider('openai').name).toBe('openai');
      expect(getProvider('google').name).toBe('google');
      expect(getProvider('mistral').name).toBe('mistral');
    });
  });

  it('answers 503 when a key is missing', () => {
    delete process.env.OPENAI_API_KEY;
    jest.isolateModules(() => {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const { getProvider } = require('../../src/services/llm');
      try {
        getProvider('openai');
        throw new Error('expected a throw');
      } catch (err) {
        expect((err as AppError).statusCode).toBe(503);
      }
    });
  });

  it('answers 400 for an unknown provider', () => {
    jest.isolateModules(() => {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const { getProvider } = require('../../src/services/llm');
      try {
        getProvider('nope');
        throw new Error('expected a throw');
      } catch (err) {
        expect((err as AppError).statusCode).toBe(400);
      }
    });
  });
});
