import crypto from 'crypto';

/**
 * API keys are random secrets shown to the user once. The database keeps only
 * a hash of each key and a short prefix for display, so a database leak does
 * not hand out working keys.
 *
 * The hash is HMAC-SHA256 with API_KEY_PEPPER when that is set (keep it outside
 * the database, for example in your secret store), or plain SHA-256 otherwise.
 * The keys carry 256 bits of randomness, so a slow password hash is not needed.
 * Changing API_KEY_PEPPER invalidates every existing key.
 */
const DEFAULT_PREFIX = 'sg_';
/** Characters kept in clear for display: the prefix plus the first 8 of the secret */
const DISPLAY_CHARS = 8;

function prefix(): string {
  return process.env.API_KEY_PREFIX || DEFAULT_PREFIX;
}

export interface IssuedApiKey {
  /** The key itself. Show it once; it is not stored. */
  apiKey: string;
  apiKeyHash: string;
  apiKeyPrefix: string;
}

export class ApiKeyService {
  generateApiKey(): string {
    return `${prefix()}${crypto.randomBytes(32).toString('base64url')}`;
  }

  hash(apiKey: string): string {
    const pepper = process.env.API_KEY_PEPPER;
    return pepper
      ? crypto.createHmac('sha256', pepper).update(apiKey).digest('hex')
      : crypto.createHash('sha256').update(apiKey).digest('hex');
  }

  displayPrefix(apiKey: string): string {
    return apiKey.slice(0, prefix().length + DISPLAY_CHARS);
  }

  /** A new key with the values to store. */
  issue(): IssuedApiKey {
    const apiKey = this.generateApiKey();
    return { apiKey, apiKeyHash: this.hash(apiKey), apiKeyPrefix: this.displayPrefix(apiKey) };
  }

  validateFormat(apiKey: string): boolean {
    return apiKey.startsWith(prefix()) && apiKey.length > prefix().length;
  }
}

export const apiKeyService = new ApiKeyService();

/** A user record without its password hash or API key hash, safe to return. */
export function publicUser<T extends { passwordHash?: unknown; apiKeyHash?: unknown }>(
  user: T
): Omit<T, 'passwordHash' | 'apiKeyHash'> {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  const { passwordHash, apiKeyHash, ...rest } = user;
  return rest;
}
