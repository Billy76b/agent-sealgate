import { LLMProvider, ProviderName } from './types';
import { AnthropicProvider } from './anthropic.provider';
import { OpenAIProvider } from './openai.provider';
import { GoogleProvider } from './google.provider';
import { MistralProvider } from './mistral.provider';
import { AppError } from '../../middleware/errorHandler';
import { ErrorCode } from '../../types';

// Providers are lazily instantiated so missing API keys only throw when that provider is requested
const registry: Partial<Record<ProviderName, LLMProvider>> = {};

function loadProvider(name: ProviderName): LLMProvider {
  if (!registry[name]) {
    try {
      switch (name) {
        case 'anthropic':
          registry[name] = new AnthropicProvider();
          break;
        case 'openai':
          registry[name] = new OpenAIProvider();
          break;
        case 'google':
          registry[name] = new GoogleProvider();
          break;
        case 'mistral':
          registry[name] = new MistralProvider();
          break;
        default:
          throw new AppError(400, `Unknown provider: ${name}`, ErrorCode.VALIDATION_ERROR);
      }
    } catch (err) {
      if (err instanceof AppError) throw err;
      throw new AppError(
        503,
        `Provider "${name}" is not configured. Set the required API key.`,
        ErrorCode.EXTERNAL_API_ERROR
      );
    }
  }
  return registry[name]!;
}

export function getProvider(name: ProviderName = 'anthropic'): LLMProvider {
  return loadProvider(name);
}

export { ProviderName };
export type { LLMProvider, LLMRequest, LLMResponse } from './types';
