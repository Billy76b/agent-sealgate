export interface SealgateArtifact {
  artifactId?: string;
  id?: string;
  /** 2 = artifactId is signed. 3 = a Markdown or text file. Absent = legacy v1. */
  signatureVersion?: 2 | 3;
  /** Version 3 only */
  format?: 'MARKDOWN' | 'TEXT';
  platform?: string;
  path?: string;
  review?: { id: string; status: 'PASSED' | 'WARNING'; accepted: string[] };
  code: string;
  type: string;
  userId: string;
  timestamp: string;
  signature: string;
  /** Attacker-controlled: only trusted if it matches a pinned issuer key. */
  publicKey: string;
}

export interface RevocationResult {
  revoked: boolean;
  revokedAt?: string;
}

export interface VerifyResult {
  valid: boolean;
  revoked: boolean;
  revokedAt?: string;
  error?: string;
  warnings?: string[];
}

export interface TrustOptions {
  /** Trusted issuer public keys (base64). Defaults to SEALGATE_TRUSTED_KEYS. */
  trustedKeys?: string[] | string;
  /** Issuer keys to refuse even if trusted (default: SEALGATE_REVOKED_KEYS) */
  revokedKeys?: string[] | string;
  /** userIds whose seals you accept (default: SEALGATE_TRUSTED_USERS). Set it on a server with open sign-up. */
  trustedUsers?: string[] | string;
  /** Accept legacy v1 signatures that do not bind artifactId. Default false. */
  allowLegacy?: boolean;
  /** ML-DSA-65 public keys (default: SEALGATE_TRUSTED_PQ_KEYS). When set, a seal must carry a matching second signature. */
  trustedPqKeys?: string[] | string;
}

export interface VerifyOptions extends TrustOptions {
  /** Revocation API base URL (your own Agent Sealgate server). Defaults to SEALGATE_API_URL. No hosted default. */
  apiUrl?: string;
  /** Skip the online revocation check. */
  offline?: boolean;
  /** Fail when no revocation API URL is configured, instead of warning. Default false. */
  requireRevocation?: boolean;
}

/**
 * Verify an artifact's Ed25519 signature against a pinned issuer key (offline).
 * Returns false if the signature is bad or the publicKey is not trusted.
 * Throws if no trusted key is configured.
 */
export function verifySignature(
  artifact: SealgateArtifact,
  options?: TrustOptions
): Promise<boolean>;

/**
 * Check whether an artifact has been revoked (online).
 */
export function checkRevocation(
  artifactId: string,
  options?: { apiUrl?: string }
): Promise<RevocationResult>;

/**
 * Full verification: pinned key + signature + revocation. Fails closed.
 */
export function verify(artifact: SealgateArtifact, options?: VerifyOptions): Promise<VerifyResult>;

export function isTrustedKey(
  publicKey: string,
  trustedKeys?: string[] | string | Set<string>
): boolean;
export function resolveTrustedKeys(
  trustedKeys?: string[] | string,
  revokedKeys?: string[] | string
): Set<string>;
export function canonicalMessage(artifact: SealgateArtifact): string;

/** The type, platform and format for a repo-relative agent file path, or null. */
export function agentFileKind(
  path: string
): { type: string; platform: string; format: 'JSON' | 'MARKDOWN' | 'TEXT' } | null;
/** The text that gets signed: strict UTF-8, no BOM, LF line endings. Throws on hidden controls. */
export function sealText(bytes: Uint8Array | string): string;

export type ActionRule = 'allow' | 'approve' | 'deny';
/** The actions a sealed file lists under `sealgate-actions`, or null. Throws if unreadable. */
export function sealedActions(artifact: SealgateArtifact): Map<string, ActionRule> | null;
/** Verify the seal, then check one action against its list. Unlisted actions are refused. */
export function authorizeAction(
  artifact: SealgateArtifact,
  action: string,
  options?: VerifyOptions & {
    approve?: (action: string, artifact: SealgateArtifact) => boolean | Promise<boolean>;
  }
): Promise<{ allowed: boolean; reason: string }>;
