import Anthropic from '@anthropic-ai/sdk';
import { LLMProvider, LLMRequest, LLMResponse, ProviderName } from './types';
import { AppError } from '../../middleware/errorHandler';
import { ErrorCode } from '../../types';

// Model used for every request. Override with ANTHROPIC_MODEL.
const MODEL = process.env.ANTHROPIC_MODEL || 'claude-opus-5-5';
const MIN_MAX_TOKENS = 4096;

export class AnthropicProvider implements LLMProvider {
  readonly name: ProviderName = 'anthropic';
  private client: Anthropic;

  constructor() {
    if (!process.env.ANTHROPIC_API_KEY) {
      throw new Error('ANTHROPIC_API_KEY is required for the Anthropic provider');
    }
    this.client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });
  }

  getModel(): string {
    return MODEL;
  }

  async generate(request: LLMRequest): Promise<LLMResponse> {
    const response = await this.client.messages.create({
      model: request.model,
      // Current Claude models think before answering and reject sampling
      // parameters such as temperature, so none is sent here. Thinking uses
      // part of max_tokens, so small requests get a floor to leave room.
      max_tokens: Math.max(request.maxTokens ?? 16000, MIN_MAX_TOKENS),
      system: request.systemPrompt,
      messages: [{ role: 'user', content: request.userPrompt }],
    });

    // The reply can start with a thinking block, so take the first text block.
    const content = response.content.find((block) => block.type === 'text');
    if (!content || content.type !== 'text') {
      throw new AppError(
        500,
        'Unexpected response from Anthropic API',
        ErrorCode.EXTERNAL_API_ERROR
      );
    }

    return {
      text: content.text,
      inputTokens: response.usage.input_tokens,
      outputTokens: response.usage.output_tokens,
      model: response.model,
    };
  }
}
