import { ArtifactType, Operation, Provider, ReviewStatus } from '../generated/tenantClient';
import { TenantPrismaClient } from '../types';
import { createId } from '@paralleldrive/cuid2';
import { signatureService } from './signature.service';
import { fingerprintService, hashArtifact } from './fingerprint.service';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';
import { MintResult } from '../types/artifact.types';
import { signProvenance } from '../utils/provenanceHmac';
import { artifactIndexService } from './artifactIndex.service';
import { contentHash } from '../utils/agentSignature';

const CERT_TTL_MS = 90 * 24 * 60 * 60 * 1000; // 90 days

function buildCode(
  review: {
    code: string;
    id: string;
    status: string;
    platform: string;
  },
  label: string | undefined,
  timestamp: string
): string {
  try {
    const parsed = JSON.parse(review.code);
    const provenance: Record<string, unknown> = {
      verified_by: 'sealgate',
      operation: 'mint',
      review_id: review.id,
      review_status: review.status,
      platform: review.platform,
      minted_at: timestamp,
      ai_generated: false,
      ...(label ? { label } : {}),
    };
    // HMAC-sign the provenance so L1 can detect post-mint tampering
    const hmac = signProvenance(provenance);
    if (hmac) provenance._hmac = hmac;
    parsed._provenance = provenance;
    return JSON.stringify(parsed, null, 2);
  } catch {
    return (
      review.code +
      `\n\n<!-- sealgate:provenance operation=mint review_id=${review.id} review_status=${review.status} minted_at=${timestamp} ai_generated=false -->`
    );
  }
}

export class MintService {
  async mint(
    db: TenantPrismaClient,
    data: {
      userId: string;
      reviewId: string;
      label?: string;
    }
  ): Promise<MintResult> {
    // Load the review record
    const review = await db.reviewRecord.findUnique({
      where: { id: data.reviewId },
    });

    if (!review) throw new AppError(404, 'Review record not found', ErrorCode.NOT_FOUND);
    if (review.userId !== data.userId)
      throw new AppError(403, 'Review record does not belong to this user', ErrorCode.FORBIDDEN);
    if (review.mintedAt !== null)
      throw new AppError(409, 'This review record has already been minted', ErrorCode.CONFLICT);
    if (review.status === ReviewStatus.FAILED) {
      throw new AppError(
        422,
        'Artifact failed security review and cannot be minted',
        ErrorCode.VALIDATION_ERROR
      );
    }

    const artifactId = createId();
    const timestamp = new Date().toISOString();
    const code = buildCode(review, data.label, timestamp);
    const { signature, publicKey } = signatureService.signArtifact({
      artifactId,
      code,
      type: review.artifactType as ArtifactType,
      userId: data.userId,
      timestamp,
    });

    const today = new Date();
    today.setHours(0, 0, 0, 0);
    const expiresAt = new Date(Date.now() + CERT_TTL_MS);

    // Single interactive transaction:
    //   1. Create artifact
    //   2. Mark review consumed + set mintedId (was two separate updates)
    //   3. Upsert usage record (was a separate service call after the transaction)
    // Atomicity gain: if any step fails, no partial state — quota is never
    // incremented without a corresponding artifact record.
    const artifact = await db.$transaction(async (tx) => {
      const created = await tx.artifact.create({
        data: {
          id: artifactId,
          createdAt: new Date(timestamp),
          userId: data.userId,
          type: review.artifactType,
          platform: review.platform,
          operation: Operation.MINT,
          code,
          prompt: null,
          provider: Provider.EXTERNAL,
          model: 'external',
          tokensUsed: 0,
          signature,
          publicKey,
          verified: true,
          expiresAt,
        },
      });

      await tx.reviewRecord.update({
        where: { id: review.id },
        data: { mintedAt: new Date(), mintedId: created.id },
      });

      await tx.usageRecord.upsert({
        where: {
          userId_date_artifactType: {
            userId: data.userId,
            date: today,
            artifactType: review.artifactType as ArtifactType,
          },
        },
        update: {
          count: { increment: 1 },
          tokensUsed: { increment: 0 },
          provider: Provider.EXTERNAL,
          model: 'external',
        },
        create: {
          userId: data.userId,
          date: today,
          artifactType: review.artifactType,
          provider: Provider.EXTERNAL,
          model: 'external',
          tokensUsed: 0,
          count: 1,
        },
      });

      return created;
    });

    // Register in the control-plane index so public verify and revocation checks find it
    await artifactIndexService.record({
      id: artifact.id,
      userId: data.userId,
      type: review.artifactType as string,
      platform: review.platform as string,
      operation: Operation.MINT,
      provider: Provider.EXTERNAL,
      model: 'external',
      signature,
      publicKey,
      contentHash: contentHash(code),
      createdAt: new Date(timestamp),
      expiresAt,
    });

    // Store KNOWN_GOOD fingerprint — enables fast-path on future scans of identical artifacts
    fingerprintService
      .store(db, {
        sha256: hashArtifact(code),
        verdict: 'KNOWN_GOOD',
        source: 'SEALGATE_MINT',
        artifactId: artifact.id,
      })
      .catch((err) => console.error('Fingerprint store failed (non-fatal):', err));

    return {
      artifactId: artifact.id,
      reviewId: review.id,
      userId: data.userId,
      code,
      contentHash: contentHash(code),
      signature,
      publicKey,
      signatureVersion: 2 as const,
      timestamp,
      platform: review.platform,
      type: review.artifactType,
    };
  }
}

export const mintService = new MintService();
