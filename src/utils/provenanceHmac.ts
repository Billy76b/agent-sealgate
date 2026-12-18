import { createHmac, timingSafeEqual } from 'crypto';

/**
 * Provenance HMAC — tamper-evident signing for _provenance fields.
 *
 * Agent Sealgate embeds a HMAC-SHA256 signature in every _provenance object it writes.
 * When a _provenance field claiming `generated_by: "sealgate"` is reviewed,
 * L1 verifies the HMAC. A mismatch means the artifact was modified after minting.
 *
 * Key: PROVENANCE_HMAC_KEY env var (256-bit secret, base64 or hex).
 * If not set, HMAC generation and verification are silently skipped.
 *
 * Canonical form: deterministic JSON with sorted keys, _hmac excluded.
 */

function getKey(): string | null {
  return process.env.PROVENANCE_HMAC_KEY ?? null;
}

function canonical(provenance: Record<string, unknown>): string {
  // Exclude _hmac from the signed payload so the signature is stable
  const { _hmac: _, ...data } = provenance;
  const sortedKeys = Object.keys(data).sort();
  // Build a stable JSON string with sorted keys
  const sorted: Record<string, unknown> = {};
  for (const k of sortedKeys) sorted[k] = data[k];
  return JSON.stringify(sorted);
}

/**
 * Compute HMAC-SHA256 of a _provenance object.
 * Returns the hex string, or null if PROVENANCE_HMAC_KEY is not set.
 */
export function signProvenance(provenance: Record<string, unknown>): string | null {
  const key = getKey();
  if (!key) return null;
  return createHmac('sha256', key).update(canonical(provenance)).digest('hex');
}

/**
 * Verify the _hmac field in a _provenance object.
 *
 * Returns:
 *   true  — HMAC is valid (artifact unmodified)
 *   false — HMAC is present but invalid (tamper detected)
 *   null  — PROVENANCE_HMAC_KEY not configured (cannot verify)
 */
export function verifyProvenance(provenance: Record<string, unknown>): boolean | null {
  const key = getKey();
  if (!key) return null;

  const { _hmac } = provenance;
  if (typeof _hmac !== 'string' || _hmac.length === 0) return false;

  const expected = createHmac('sha256', key).update(canonical(provenance)).digest('hex');

  try {
    const a = Buffer.from(_hmac, 'hex');
    const b = Buffer.from(expected, 'hex');
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  } catch {
    return false;
  }
}
