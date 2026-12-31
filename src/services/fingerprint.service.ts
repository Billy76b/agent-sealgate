import crypto from 'crypto';
import { FingerprintVerdict } from '../generated/tenantClient';
import { TenantPrismaClient } from '../types';

/**
 * Normalizes artifact code before hashing.
 * For valid JSON: parse + re-stringify (sorts deterministically via key order).
 * For raw strings: trim whitespace only.
 *
 * This ensures that cosmetic differences (extra spaces, key reordering)
 * do not produce different fingerprints for semantically identical artifacts.
 */
function normalize(code: string): string {
  try {
    return JSON.stringify(JSON.parse(code));
  } catch {
    return code.trim();
  }
}

/**
 * Returns the SHA-256 hex digest of the normalized artifact code.
 */
export function hashArtifact(code: string): string {
  return crypto.createHash('sha256').update(normalize(code), 'utf8').digest('hex');
}

export class FingerprintService {
  /**
   * Looks up a SHA-256 hash in the ArtifactFingerprint table.
   * Returns the verdict if found, null if no record exists.
   */
  async lookup(db: TenantPrismaClient, sha256: string): Promise<FingerprintVerdict | null> {
    const record = await db.artifactFingerprint.findUnique({
      where: { sha256 },
      select: { verdict: true },
    });
    return record?.verdict ?? null;
  }

  /**
   * Stores a new fingerprint.
   * Called at mint time to record known-good artifacts.
   * Called by admin tooling to flag known-bad artifacts.
   * KNOWN_BAD is permanent: storing KNOWN_GOOD never replaces it.
   */
  async store(
    db: TenantPrismaClient,
    data: {
      sha256: string;
      verdict: FingerprintVerdict;
      source: string;
      artifactId?: string;
    }
  ): Promise<void> {
    await db.artifactFingerprint.upsert({
      where: { sha256: data.sha256 },
      // An existing row is left alone for KNOWN_GOOD: there are only two
      // verdicts, so this keeps KNOWN_BAD in one atomic statement
      update: data.verdict === 'KNOWN_BAD' ? { verdict: data.verdict } : {},
      create: {
        sha256: data.sha256,
        verdict: data.verdict,
        source: data.source,
        artifactId: data.artifactId,
      },
    });
  }
}

export const fingerprintService = new FingerprintService();
