export interface AgentKeys {
  /** base64 raw 32-byte Ed25519 public key */
  publicKey: string;
  /** base64 32-byte Ed25519 seed. Keep secret. */
  privateKey: string;
}

export interface SealFile {
  /** How path is hashed. Worked out from the path when left out. */
  format?: 'JSON' | 'MARKDOWN' | 'TEXT';
  artifactId: string;
  /** File contents, exactly as the agent loads them */
  content?: string | Buffer;
  /** Path to read the file from */
  path?: string;
  /** A content hash you computed yourself (SHA-256 hex) */
  contentHash?: string;
}

export interface Seal {
  sealHash: string;
  files: Array<{ artifactId: string; contentHash: string }>;
}

export interface AgentKeyRecord {
  keyid: string;
  publicKey: string;
  status: 'current' | 'retiring' | 'retired' | 'revoked';
  createdAt: string;
  /** When a rotated-out key stops being accepted */
  retiresAt: string | null;
  revokedAt: string | null;
}

export interface AgentRecord {
  id: string;
  name: string;
  owner: string;
  /** A domain the owner proved by DNS; only as fresh as the record you hold */
  verifiedDomain?: string | null;
  publicKey: string;
  keyid: string;
  sealHash: string;
  status: 'ACTIVE' | 'REVOKED';
  revokedAt: string | null;
  revokedReason: string | null;
  createdAt: string;
  sealedFiles: Array<{
    artifactId: string;
    contentHash: string;
    valid: boolean;
    expiresAt?: string | null;
  }>;
  /** Every key the agent has had, newest first */
  keys?: AgentKeyRecord[];
}

export interface RevocationList {
  generatedAt: string;
  /** Sealed files that are revoked or expired */
  files?: Array<{ artifactId: string; at: string | null }>;
  /** Each active agent's current seal, as SHA-256(agentId) and SHA-256(agentId:sealHash) */
  seals?: Array<{ agent: string; seal: string }>;
  agents: Array<{ id: string; revokedAt: string }>;
  keys: Array<{ keyid: string; agentId: string; reason: 'revoked' | 'retired'; at: string }>;
}

export type PrivateKeySource =
  | { keychain: { service: string; account: string } }
  | { file: string }
  | { env: string };

export interface AgentHttpRequest {
  method: string;
  /** Absolute URL */
  url: string;
  headers?: Record<string, string | string[] | undefined>;
  body?: string | Buffer;
}

export interface SignRequestOptions {
  agentId: string;
  privateKey: string;
  apiUrl?: string;
  signatureAgent?: string;
  /** Re-hashed on every call, so a changed file is caught at once */
  sealFiles?: SealFile[];
  sealHash?: string;
  maxAgeSeconds?: number;
  now?: number;
  nonce?: string;
}

export interface NonceStore {
  checkAndStore(key: string, ttlSeconds: number): Promise<boolean>;
}

export interface AgentCheck {
  (ctx: {
    agent: AgentRecord;
    request: AgentHttpRequest;
  }):
    | Promise<{ verdict: 'block' | 'pass'; reason?: string } | void>
    | { verdict: 'block' | 'pass'; reason?: string }
    | void;
}

export interface VerifyAgentOptions {
  /** Your own host(s). Requests signed for any other host are refused. */
  expectedAuthority?: string | string[];
  /** Only let in agents whose owner proved one of these domains (exact match) */
  allowedDomains?: string[];
  /** Reuse an agent's record from the server for this long (default 0: always ask) */
  cacheSeconds?: number;
  /** Extra checks that may refuse a request after the built-in checks pass */
  checks?: AgentCheck[];
  /** The Agent Sealgate server you trust */
  apiUrl?: string;
  /** Agent records you pinned yourself (offline) */
  agents?: AgentRecord[] | Record<string, AgentRecord>;
  /** With pinned agents: the server's GET /api/agents/revoked, so revocations reach you */
  revocationUrl?: string;
  /** How long to keep the revocation list (default 60) */
  revocationTtlSeconds?: number;
  nonceStore?: NonceStore;
  maxAgeSeconds?: number;
  now?: number;
}

export interface AgentVerifyResult {
  valid: boolean;
  error?: string;
  agent?: AgentRecord;
}

export const SIGNATURE_TAG: 'web-bot-auth';
export const DIRECTORY_MEDIA_TYPE: string;

export function generateAgentKeys(): AgentKeys;
export function publicKeyFromPrivate(privateKey: string): string;
export function jwkThumbprint(publicKey: string): string;
export function contentHash(content: string | Buffer): string;
export function computeSeal(files: SealFile[]): Seal;
export function registrationMessage(details: {
  publicKey: string;
  owner: string;
  name: string;
  sealHash: string;
}): string;
export function resealMessage(agentId: string, sealHash: string): string;
export function signRegistration(
  details: { publicKey: string; owner: string; name: string; sealHash: string },
  privateKey: string
): string;
export function signReseal(agentId: string, sealHash: string, privateKey: string): string;
export function rotationMessage(agentId: string, publicKey: string, sealHash: string): string;
/** The proof for POST /api/agents/:id/keys, signed by the NEW key */
export function signRotation(
  agentId: string,
  newPublicKey: string,
  sealHash: string,
  newPrivateKey: string
): string;
/** Load a private key from the OS key store, a locked-down file or an environment variable */
export function loadPrivateKey(
  source: PrivateKeySource,
  options?: { platform?: string; runner?: (cmd: string, args: string[]) => string }
): string;
/** Returns the headers to add to the request */
export function signRequest(
  request: AgentHttpRequest,
  options: SignRequestOptions
): Record<string, string>;
export function parseAgentRequest(
  request: AgentHttpRequest,
  options?: { now?: number; maxAgeSeconds?: number }
): { ok: true; value: Record<string, unknown> } | { ok: false; error: string };
export function verifyAgentRequest(
  request: AgentHttpRequest,
  options?: VerifyAgentOptions
): Promise<AgentVerifyResult>;
export function verifyWithServer(
  request: AgentHttpRequest,
  options: { apiUrl?: string; expectedAuthority: string | string[] }
): Promise<AgentVerifyResult>;
export function createMemoryNonceStore(): NonceStore;
