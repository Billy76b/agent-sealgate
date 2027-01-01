import { loadSigningSeed } from './signature.service';

/**
 * Optional second seal signature with ML-DSA-65 (FIPS 204), alongside Ed25519.
 * Off unless PQ_SIGNING_KEY_SEED_FILE or PQ_SIGNING_KEY_SEED is set. Use a seed
 * of its own, never the Ed25519 one.
 */
export interface PqSignature {
  alg: 'ML-DSA-65';
  publicKey: string;
  signature: string;
}

interface MlDsa {
  keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

// The library ships only as an ES module; see loadMistral for why both paths exist.
const nativeImport = new Function('specifier', 'return import(specifier)') as (
  specifier: string
) => Promise<{ ml_dsa65: MlDsa }>;

async function loadMlDsa(): Promise<MlDsa> {
  try {
    return require('@noble/post-quantum/ml-dsa.js').ml_dsa65; // eslint-disable-line @typescript-eslint/no-require-imports
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ERR_REQUIRE_ESM') throw err;
    return (await nativeImport('@noble/post-quantum/ml-dsa.js')).ml_dsa65;
  }
}

const bytes = (b64: string) => new Uint8Array(Buffer.from(b64, 'base64'));
const base64 = (data: Uint8Array) => Buffer.from(data).toString('base64');

export class PqSignatureService {
  private readonly seed: Buffer | null;

  constructor(private readonly env: NodeJS.ProcessEnv = process.env) {
    this.seed = loadSigningSeed({
      SIGNING_KEY_SEED_FILE: env.PQ_SIGNING_KEY_SEED_FILE,
      SIGNING_KEY_SEED: env.PQ_SIGNING_KEY_SEED,
    });
    if (this.seed && env.PQ_SIGNING_KEY_SEED === env.SIGNING_KEY_SEED && env.SIGNING_KEY_SEED) {
      throw new Error('PQ_SIGNING_KEY_SEED must differ from SIGNING_KEY_SEED');
    }
  }

  /** The second signature over an exact signed message, or null when not configured. */
  async sign(message: string): Promise<PqSignature | null> {
    if (!this.seed) return null;
    const mlDsa = await loadMlDsa();
    const keys = mlDsa.keygen(new Uint8Array(this.seed));
    return {
      alg: 'ML-DSA-65',
      publicKey: base64(keys.publicKey),
      signature: base64(mlDsa.sign(new TextEncoder().encode(message), keys.secretKey)),
    };
  }

  /** The current public key plus any previous ones in SEALGATE_TRUSTED_PQ_KEYS. */
  async getKeys(): Promise<string[]> {
    const keys = (this.env.SEALGATE_TRUSTED_PQ_KEYS || '')
      .split(',')
      .map((k) => k.trim())
      .filter(Boolean);
    if (this.seed) {
      const mlDsa = await loadMlDsa();
      keys.unshift(base64(mlDsa.keygen(new Uint8Array(this.seed)).publicKey));
    }
    return [...new Set(keys)];
  }

  /** True only for a valid signature from a trusted key. */
  async verify(message: string, signature: string, publicKey: string): Promise<boolean> {
    if (!(await this.getKeys()).includes(publicKey)) return false;
    const mlDsa = await loadMlDsa();
    try {
      return mlDsa.verify(bytes(signature), new TextEncoder().encode(message), bytes(publicKey));
    } catch {
      return false;
    }
  }
}

export const pqSignatureService = new PqSignatureService();
