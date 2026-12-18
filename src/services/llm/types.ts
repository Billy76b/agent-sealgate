export type ProviderName = 'anthropic' | 'openai' | 'google' | 'mistral';

export interface LLMRequest {
  model: string;
  systemPrompt: string;
  userPrompt: string;
  maxTokens?: number;
  temperature?: number;
}

export interface LLMResponse {
  text: string;
  inputTokens: number;
  outputTokens: number;
  model: string;
}

export interface LLMProvider {
  readonly name: ProviderName;
  getModel(): string;
  generate(request: LLMRequest): Promise<LLMResponse>;
}
