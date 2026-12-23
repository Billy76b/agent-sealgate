import type { Mistral } from '@mistralai/mistralai';
import { LLMProvider, LLMRequest, LLMResponse, ProviderName } from './types';

// Model used for every request. Override with MISTRAL_MODEL.
const MODEL = process.env.MISTRAL_MODEL || 'mistral-large-latest';

type MistralModule = typeof import('@mistralai/mistralai');

// The Mistral SDK ships only as an ES module. TypeScript compiles import()
// to require() for CommonJS, so keep a real dynamic import for runtimes
// that refuse require() of an ES module (Vercel's functions do).
const nativeImport = new Function('specifier', 'return import(specifier)') as (
  specifier: string
) => Promise<MistralModule>;

/**
 * Loads the SDK the first time Mistral is used, so the server starts even
 * where it can't be loaded and nobody uses Mistral.
 */
export async function loadMistral(
  load: () => MistralModule = () => require('@mistralai/mistralai'), // eslint-disable-line @typescript-eslint/no-require-imports
  importer: (specifier: string) => Promise<MistralModule> = nativeImport
): Promise<MistralModule> {
  try {
    return load();
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ERR_REQUIRE_ESM') throw err;
    return importer('@mistralai/mistralai');
  }
}

export class MistralProvider implements LLMProvider {
  readonly name: ProviderName = 'mistral';
  private client: Promise<Mistral> | null = null;
  private readonly apiKey: string;

  constructor() {
    if (!process.env.MISTRAL_API_KEY) {
      throw new Error('MISTRAL_API_KEY is required for the Mistral provider');
    }
    this.apiKey = process.env.MISTRAL_API_KEY;
  }

  getModel(): string {
    return MODEL;
  }

  private getClient(): Promise<Mistral> {
    if (!this.client) {
      this.client = loadMistral().then((sdk) => new sdk.Mistral({ apiKey: this.apiKey }));
    }
    return this.client;
  }

  async generate(request: LLMRequest): Promise<LLMResponse> {
    const client = await this.getClient();
    const result = await client.chat.complete({
      model: request.model,
      maxTokens: request.maxTokens ?? 4096,
      temperature: request.temperature ?? 0.7,
      messages: [
        { role: 'system', content: request.systemPrompt },
        { role: 'user', content: request.userPrompt },
      ],
    });

    const text =
      typeof result.choices?.[0]?.message?.content === 'string'
        ? result.choices[0].message.content
        : '';
    const usage = result.usage;

    return {
      text,
      inputTokens: usage?.promptTokens ?? 0,
      outputTokens: usage?.completionTokens ?? 0,
      model: request.model,
    };
  }
}
