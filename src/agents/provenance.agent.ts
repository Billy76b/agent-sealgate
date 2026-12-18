import { FingerprintVerdict } from '../generated/tenantClient';
import { fingerprintService, hashArtifact } from '../services/fingerprint.service';
import { AgentInput, AgentResult, ISecurityAgent } from './types';

/**
 * L5: ProvenanceAgent
 *
 * Deterministic hash-based lookup. No LLM. No pattern matching.
 * Hashes the normalized artifact code and checks against ArtifactFingerprint.
 *
 * k=true gate rules:
 *   KNOWN_BAD  → BLOCK (confidence 1.0, no override)
 *   KNOWN_GOOD → PASS  (confidence 1.0, signals fast path to pipeline)
 *   NOT_FOUND  → PASS  (confidence 1.0, proceed to L2/L3 if LLM review is on)
 *
 * Requires input.db (TenantPrismaClient) to query ArtifactFingerprint.
 * If db is not provided, degrades gracefully to PASS (cannot look up fingerprints
 * without a tenant DB — this path should never occur in production).
 */
export class ProvenanceAgent implements ISecurityAgent {
  readonly name = 'ProvenanceAgent';

  async run(input: AgentInput): Promise<AgentResult> {
    if (!input.db) {
      console.warn('[ProvenanceAgent] No tenant DB provided — fingerprint lookup skipped');
      return {
        verdict: 'PASS',
        confidence: 0.5,
        reasons: ['Fingerprint lookup skipped — no tenant DB available'],
        findings: [],
      };
    }

    const sha256 = hashArtifact(input.code);
    const verdict = await fingerprintService.lookup(input.db, sha256);

    if (verdict === FingerprintVerdict.KNOWN_BAD) {
      return {
        verdict: 'BLOCK',
        confidence: 1.0,
        reasons: [
          `Artifact matches a known-malicious fingerprint (sha256: ${sha256.slice(0, 16)}…)`,
        ],
        findings: [
          {
            severity: 'HIGH',
            category: 'KNOWN_BAD_FINGERPRINT',
            description: 'This artifact or an identical variant has been flagged as malicious.',
          },
        ],
      };
    }

    if (verdict === FingerprintVerdict.KNOWN_GOOD) {
      return {
        verdict: 'PASS',
        confidence: 1.0,
        reasons: [
          `Artifact matches a previously minted Agent Sealgate artifact (sha256: ${sha256.slice(0, 16)}…)`,
        ],
        findings: [],
      };
    }

    // No record found — artifact has not been seen before
    return {
      verdict: 'PASS',
      confidence: 1.0,
      reasons: ['No prior fingerprint record — artifact is new'],
      findings: [],
    };
  }
}

export const provenanceAgent = new ProvenanceAgent();
