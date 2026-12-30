import fs from 'fs';
import nacl from 'tweetnacl';
import { jwkThumbprint } from '../utils/agentSignature';

/**
 * Read the signing seed from SIGNING_KEY_SEED_FILE (a file your secret store
 * mounts, readable only by this process's user) or SIGNING_KEY_SEED.
 */
export function loadSigningSeed(
  env: NodeJS.ProcessEnv = process.env,
  platform = process.platform
): Buffer | null {
  let raw: string | undefined;
  if (env.SIGNING_KEY_SEED_FILE) {
    const file = env.SIGNING_KEY_SEED_FILE;
    const st = fs.statSync(file);
    if (platform !== 'win32' && (st.mode & 0o077) !== 0) {
      throw new Error(
        `SIGNING_KEY_SEED_FILE ${file} can be read by other users; run chmod 600 on it`
      );
    }
    raw = fs.readFileSync(file, 'utf8').trim();
  } else if (env.SIGNING_KEY_SEED) {
    raw = env.SIGNING_KEY_SEED;
  }
  if (!raw) return null;
  const seed = Buffer.from(raw, 'base64');
  if (seed.length !== 32) {
    throw new Error('The signing seed must be 32 bytes (base64 encoded)');
  }
  return seed;
}

function keyList(value: string | undefined): string[] {
  return (value || '')
    .split(',')
    .map((k) => k.trim())
    .filter(Boolean);
}

export interface IssuerKeyInfo {
  kid: string;
  publicKey: string;
  status: 'current' | 'previous';
}

/**
 * Digital Signature Service using Ed25519
 * Provides cryptographic verification for generated artifacts
 */
export class SignatureService {
  private keyPair: nacl.SignKeyPair;
  private publicKeyBase64: string;

  constructor() {
    // Production: mount the seed from a secret store as a file (SIGNING_KEY_SEED_FILE)
    // or inject it as SIGNING_KEY_SEED. See README, "Keeping the signing key".
    const seed = loadSigningSeed();

    if (seed) {
      this.keyPair = nacl.sign.keyPair.fromSeed(seed);
    } else {
      if (process.env.NODE_ENV === 'production') {
        throw new Error(
          'SIGNING_KEY_SEED_FILE or SIGNING_KEY_SEED is required in production. ' +
            "Generate with: node -e \"const n=require('tweetnacl'),u=require('tweetnacl-util');console.log(u.encodeBase64(n.randomBytes(32)))\""
        );
      }
      // Generate ephemeral keypair (development only)
      this.keyPair = nacl.sign.keyPair();
      console.warn(
        '⚠️  No SIGNING_KEY_SEED provided. Generated ephemeral keypair. Signatures will not persist across restarts!'
      );
      // Never log the seed: it is the private key.
      console.warn(
        '   To fix: set SIGNING_KEY_SEED to a 32-byte base64 value kept in your secret store.'
      );
    }

    this.publicKeyBase64 = Buffer.from(this.keyPair.publicKey).toString('base64');
  }

  /**
   * Sign artifact code with Ed25519 signature
   */
  sign(artifactCode: string): string {
    const message = Buffer.from(artifactCode, 'utf8');
    const signature = nacl.sign.detached(message, this.keyPair.secretKey);
    return Buffer.from(signature).toString('base64');
  }

  /**
   * Verify artifact signature
   */
  verify(artifactCode: string, signatureBase64: string, publicKeyBase64: string): boolean {
    try {
      const message = Buffer.from(artifactCode, 'utf8');
      const signature = Buffer.from(signatureBase64, 'base64');
      const publicKey = Buffer.from(publicKeyBase64, 'base64');

      return nacl.sign.detached.verify(message, signature, publicKey);
    } catch {
      return false;
    }
  }

  /**
   * Get the public key for verification
   */
  getPublicKey(): string {
    return this.publicKeyBase64;
  }

  /** The key ID of a public key: its RFC 7638 JWK thumbprint, as agent keys use. */
  static keyIdFor(publicKeyBase64: string): string | null {
    return jwkThumbprint(publicKeyBase64);
  }

  /** The key ID of this server's current signing key */
  getKeyId(): string {
    return SignatureService.keyIdFor(this.publicKeyBase64) as string;
  }

  /**
   * Keys a verifier should accept, with their IDs: the current key and any
   * previous keys in SEALGATE_TRUSTED_KEYS. Keys in SEALGATE_REVOKED_KEYS are
   * left out and listed by ID, so a leaked old key stops verifying.
   */
  getKeyInfo(): { keys: IssuerKeyInfo[]; revoked: string[] } {
    const keys: IssuerKeyInfo[] = [];
    for (const k of this.getTrustedKeys()) {
      keys.push({
        kid: SignatureService.keyIdFor(k) as string,
        publicKey: k,
        status: k === this.publicKeyBase64 ? 'current' : 'previous',
      });
    }
    const revoked = [...this.getRevokedKeys()].map((k) => SignatureService.keyIdFor(k) as string);
    return { keys, revoked };
  }

  /** Keys listed in SEALGATE_REVOKED_KEYS (comma-separated base64) */
  getRevokedKeys(): Set<string> {
    const out = new Set<string>();
    for (const k of keyList(process.env.SEALGATE_REVOKED_KEYS)) {
      const n = SignatureService.normalizeKey(k);
      if (n) out.add(n);
    }
    return out;
  }

  /**
   * Sign and verify in one operation (for testing)
   */
  signAndVerify(artifactCode: string): { signature: string; publicKey: string; verified: boolean } {
    const signature = this.sign(artifactCode);
    const publicKey = this.getPublicKey();
    const verified = this.verify(artifactCode, signature, publicKey);

    return { signature, publicKey, verified };
  }

  /**
   * Canonical bytes for an artifact signature.
   *
   * v2 (artifactId given): binds the artifact id, so a signed artifact can't be
   * paired with another artifact's id to dodge a revocation check.
   * v1 (legacy): { code, type, userId, timestamp } only.
   */
  static canonical(artifact: {
    artifactId?: string;
    code: string;
    type: string;
    userId: string;
    timestamp: string;
  }): string {
    if (artifact.artifactId) {
      return JSON.stringify({
        v: 2,
        artifactId: artifact.artifactId,
        code: artifact.code,
        type: artifact.type,
        userId: artifact.userId,
        timestamp: artifact.timestamp,
      });
    }
    return JSON.stringify({
      code: artifact.code,
      type: artifact.type,
      userId: artifact.userId,
      timestamp: artifact.timestamp,
    });
  }

  /**
   * Sign an artifact. Pass artifactId to produce a v2 signature.
   */
  signArtifact(artifact: {
    artifactId?: string;
    code: string;
    type: string;
    userId: string;
    timestamp: string;
  }): { signature: string; publicKey: string; signatureVersion: 1 | 2 } {
    const signature = this.sign(SignatureService.canonical(artifact));
    const publicKey = this.getPublicKey();

    return { signature, publicKey, signatureVersion: artifact.artifactId ? 2 : 1 };
  }

  /**
   * Keys this server accepts as issuers: its own signing key plus any listed in
   * SEALGATE_TRUSTED_KEYS (comma-separated base64), e.g. previous keys after a
   * rotation, minus any in SEALGATE_REVOKED_KEYS. A key that merely appears in
   * an artifact record is not trusted.
   */
  getTrustedKeys(): Set<string> {
    const revoked = this.getRevokedKeys();
    const keys = new Set<string>();
    if (!revoked.has(this.publicKeyBase64)) keys.add(this.publicKeyBase64);
    for (const k of keyList(process.env.SEALGATE_TRUSTED_KEYS)) {
      const n = SignatureService.normalizeKey(k);
      if (n && !revoked.has(n)) keys.add(n);
    }
    return keys;
  }

  isTrustedPublicKey(publicKeyBase64: string): boolean {
    const n = SignatureService.normalizeKey(publicKeyBase64);
    return n !== null && this.getTrustedKeys().has(n);
  }

  private static normalizeKey(key: string): string | null {
    if (typeof key !== 'string' || key.trim() === '') return null;
    const bytes = Buffer.from(key.trim(), 'base64');
    if (bytes.length !== nacl.sign.publicKeyLength) return null;
    return bytes.toString('base64');
  }

  /**
   * Verify an artifact signature. Returns false if the key is not a trusted
   * issuer key, even when the signature itself is mathematically valid.
   */
  verifyArtifact(
    artifact: {
      artifactId?: string;
      code: string;
      type: string;
      userId: string;
      timestamp: string;
    },
    signatureBase64: string,
    publicKeyBase64: string
  ): boolean {
    return this.verifyMessage(
      SignatureService.canonical(artifact),
      signatureBase64,
      publicKeyBase64
    );
  }

  /** Verify an exact signed message against a trusted issuer key. */
  verifyMessage(message: string, signatureBase64: string, publicKeyBase64: string): boolean {
    if (!this.isTrustedPublicKey(publicKeyBase64)) return false;
    return this.verify(message, signatureBase64, publicKeyBase64);
  }
}

export const signatureService = new SignatureService();
