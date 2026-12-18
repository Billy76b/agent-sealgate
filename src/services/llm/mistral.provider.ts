import { Mistral } from '@mistralai/mistralai';
import { LLMProvider, LLMRequest, LLMResponse, ProviderName } from './types';

// Model used for every request. Override with MISTRAL_MODEL.
const MODEL = process.env.MISTRAL_MODEL || 'mistral-large-latest';

export class MistralProvider implements LLMProvider {
  readonly name: ProviderName = 'mistral';
  private client: Mistral;

  constructor() {
    if (!process.env.MISTRAL_API_KEY) {
      throw new Error('MISTRAL_API_KEY is required for the Mistral provider');
    }
    this.client = new Mistral({ apiKey: process.env.MISTRAL_API_KEY });
  }

  getModel(): string {
    return MODEL;
  }

  async generate(request: LLMRequest): Promise<LLMResponse> {
    const result = await this.client.chat.complete({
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
