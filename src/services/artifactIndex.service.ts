import { controlPrisma } from '../config/controlPlane';

/**
 * ArtifactIndex lives on the control plane and maps every signed artifact to
 * its owner, so the public endpoints (verify, badge, revocation check) can
 * find the right tenant database without an API key.
 */
export interface ArtifactIndexEntry {
  id: string;
  userId: string;
  type: string;
  platform: string;
  operation: string;
  provider: string;
  model: string;
  signature: string;
  publicKey: string;
  /** SHA-256 hex of the exact signed content (see utils/agentSignature) */
  contentHash?: string;
  createdAt: Date;
  expiresAt: Date | null;
}

export class ArtifactIndexService {
  /** Record a newly signed artifact. Failures are logged, never thrown. */
  async record(entry: ArtifactIndexEntry): Promise<void> {
    try {
      await controlPrisma.artifactIndex.create({ data: { ...entry, verified: true } });
    } catch (err) {
      console.error('[ArtifactIndex] Failed to write index entry (non-fatal):', err);
    }
  }

  /** The owner of an artifact, or null if the id is not in the index. */
  async findOwner(artifactId: string): Promise<string | null> {
    const entry = await controlPrisma.artifactIndex.findUnique({
      where: { id: artifactId },
      select: { userId: true },
    });
    return entry?.userId ?? null;
  }

  /** Mark an artifact as no longer verified (revoked). */
  async markRevoked(artifactId: string): Promise<void> {
    await controlPrisma.artifactIndex.updateMany({
      where: { id: artifactId },
      data: { verified: false },
    });
  }
}

export const artifactIndexService = new ArtifactIndexService();
