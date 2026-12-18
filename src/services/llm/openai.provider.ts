import OpenAI from 'openai';
import { LLMProvider, LLMRequest, LLMResponse, ProviderName } from './types';

// Model used for every request. Override with OPENAI_MODEL.
const MODEL = process.env.OPENAI_MODEL || 'gpt-4o';

export class OpenAIProvider implements LLMProvider {
  readonly name: ProviderName = 'openai';
  private client: OpenAI;

  constructor() {
    if (!process.env.OPENAI_API_KEY) {
      throw new Error('OPENAI_API_KEY is required for the OpenAI provider');
    }
    this.client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
  }

  getModel(): string {
    return MODEL;
  }

  async generate(request: LLMRequest): Promise<LLMResponse> {
    const completion = await this.client.chat.completions.create({
      model: request.model,
      max_tokens: request.maxTokens ?? 4096,
      temperature: request.temperature ?? 0.7,
      messages: [
        { role: 'system', content: request.systemPrompt },
        { role: 'user', content: request.userPrompt },
      ],
    });

    const text = completion.choices[0]?.message?.content ?? '';
    const usage = completion.usage;

    return {
      text,
      inputTokens: usage?.prompt_tokens ?? 0,
      outputTokens: usage?.completion_tokens ?? 0,
      model: completion.model,
    };
  }
}
