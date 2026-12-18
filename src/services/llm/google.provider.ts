import { GoogleGenerativeAI } from '@google/generative-ai';
import { LLMProvider, LLMRequest, LLMResponse, ProviderName } from './types';

// Model used for every request. Override with GOOGLE_MODEL.
const MODEL = process.env.GOOGLE_MODEL || 'gemini-1.5-pro';

export class GoogleProvider implements LLMProvider {
  readonly name: ProviderName = 'google';
  private client: GoogleGenerativeAI;

  constructor() {
    if (!process.env.GOOGLE_API_KEY) {
      throw new Error('GOOGLE_API_KEY is required for the Google provider');
    }
    this.client = new GoogleGenerativeAI(process.env.GOOGLE_API_KEY);
  }

  getModel(): string {
    return MODEL;
  }

  async generate(request: LLMRequest): Promise<LLMResponse> {
    const model = this.client.getGenerativeModel({
      model: request.model,
      systemInstruction: request.systemPrompt,
    });

    const result = await model.generateContent({
      contents: [{ role: 'user', parts: [{ text: request.userPrompt }] }],
      generationConfig: {
        maxOutputTokens: request.maxTokens ?? 4096,
        temperature: request.temperature ?? 0.7,
      },
    });

    const text = result.response.text();
    const usage = result.response.usageMetadata;

    return {
      text,
      inputTokens: usage?.promptTokenCount ?? 0,
      outputTokens: usage?.candidatesTokenCount ?? 0,
      model: request.model,
    };
  }
}
