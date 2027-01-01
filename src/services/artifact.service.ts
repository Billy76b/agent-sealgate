import { ArtifactType, Provider } from '../generated/tenantClient';
import { TenantPrismaClient } from '../types';
import { artifactIndexService } from './artifactIndex.service';
import { contentHash } from '../utils/agentSignature';
import { createId } from '@paralleldrive/cuid2';
import { SignatureService, signatureService } from './signature.service';
import { pqSignatureService } from './pqSignature.service';
import { canonicalV3, SealedReview } from '../utils/sealFormat';

const CERT_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days

export class ArtifactService {
  async store(
    db: TenantPrismaClient,
    data: {
      userId: string;
      type: ArtifactType;
      code: string;
      prompt?: string | null;
      provider: Provider;
      model: string;
      tokensUsed: number;
    }
  ) {
    // Pre-generate the id and pin createdAt to the signed timestamp so the
    // stored record can be re-verified later (v2 signature binds the id).
    const id = createId();
    const timestamp = new Date().toISOString();

    const { signature, publicKey } = signatureService.signArtifact({
      artifactId: id,
      code: data.code,
      type: data.type,
      userId: data.userId,
      timestamp,
    });

    const pq = await pqSignatureService.sign(
      SignatureService.canonical({
        artifactId: id,
        code: data.code,
        type: data.type,
        userId: data.userId,
        timestamp,
      })
    );

    const expiresAt = new Date(Date.now() + CERT_TTL_MS);

    const artifact = await db.artifact.create({
      data: {
        id,
        createdAt: new Date(timestamp),
        userId: data.userId,
        type: data.type,
        code: data.code,
        prompt: data.prompt,
        provider: data.provider,
        model: data.model,
        tokensUsed: data.tokensUsed,
        signature,
        publicKey,
        ...(pq && { pqSignature: pq.signature, pqPublicKey: pq.publicKey }),
        verified: true,
        expiresAt,
      },
    });

    // Write to control-plane ArtifactIndex so the public endpoints can find it
    await artifactIndexService.record({
      id: artifact.id,
      userId: data.userId,
      type: data.type as string,
      platform: artifact.platform as string,
      operation: artifact.operation as string,
      provider: data.provider as string,
      model: data.model,
      signature,
      publicKey,
      contentHash: contentHash(data.code),
      createdAt: artifact.createdAt,
      expiresAt,
    });

    return artifact;
  }

  async verifyArtifact(db: TenantPrismaClient, artifactId: string): Promise<boolean> {
    const artifact = await db.artifact.findUnique({
      where: { id: artifactId },
    });

    if (!artifact) return false;
    // Rebuild the exact signed message: version 3 for Markdown and text, else 2
    const message =
      artifact.signatureVersion === 3
        ? canonicalV3({
            artifactId: artifact.id,
            format: artifact.format,
            type: artifact.type,
            platform: artifact.platform,
            path: artifact.path ?? '',
            code: artifact.code,
            userId: artifact.userId,
            timestamp: artifact.createdAt.toISOString(),
            review: artifact.sealedReview as unknown as SealedReview,
          })
        : SignatureService.canonical({
            artifactId: artifact.id,
            code: artifact.code,
            type: artifact.type,
            userId: artifact.userId,
            timestamp: artifact.createdAt.toISOString(),
          });
    // Require a trusted issuer key, and the second signature too if one was stored
    if (!signatureService.verifyMessage(message, artifact.signature, artifact.publicKey)) {
      return false;
    }
    if (!artifact.pqSignature) return true;
    return pqSignatureService.verify(message, artifact.pqSignature, artifact.pqPublicKey ?? '');
  }

  async getUserArtifacts(db: TenantPrismaClient, userId: string, limit = 50) {
    return db.artifact.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      take: limit,
      select: {
        id: true,
        type: true,
        prompt: true,
        provider: true,
        model: true,
        tokensUsed: true,
        signature: true,
        publicKey: true,
        verified: true,
        createdAt: true,
      },
    });
  }

  async getArtifact(db: TenantPrismaClient, artifactId: string, userId: string) {
    return db.artifact.findFirst({
      where: { id: artifactId, userId },
    });
  }
}

export const artifactService = new ArtifactService();
