import { Response, NextFunction } from 'express';
import { SignatureService } from '../services/signature.service';
import { artifactService } from '../services/artifact.service';
import { z } from 'zod';
import { ArtifactType } from '../generated/tenantClient';
import { timingSafeEqual } from 'crypto';
import { studioService } from '../services/studio.service';
import { auditService } from '../services/audit.service';
import { fingerprintService, hashArtifact } from '../services/fingerprint.service';
import { webhookService } from '../services/webhook.service';
import { artifactIndexService } from '../services/artifactIndex.service';
import { AuthenticatedRequest, ApiResponse, ErrorCode } from '../types';
import { AppError } from '../middleware/errorHandler';

const ARTIFACT_TYPES = [
  'SLASH_COMMAND',
  'SUB_AGENT',
  'MCP_SERVER',
  'SKILL',
  'GPT_INSTRUCTIONS',
  'GPT_ACTION',
  'GEMINI_EXTENSION',
  'GEMINI_PROMPT',
] as const;

const studioGenerateSchema = z.object({
  type: z.enum(ARTIFACT_TYPES, {
    error: () => `Invalid artifact type. Choose: ${ARTIFACT_TYPES.join(', ')}`,
  }),
  prompt: z
    .string()
    .min(10, 'Prompt must be at least 10 characters')
    .max(5000, 'Prompt must not exceed 5000 characters'),
  provider: z.enum(['anthropic', 'openai', 'google', 'mistral']).optional().default('anthropic'),
  label: z.string().max(200).optional(),
});

/** A minted file without what minting added, for when its review record is gone. */
function withoutProvenance(code: string): string {
  try {
    const parsed = JSON.parse(code);
    delete parsed._provenance;
    return JSON.stringify(parsed);
  } catch {
    return code.replace(/\n\n<!-- sealgate:provenance [^\n]*-->\s*$/, '');
  }
}

export class StudioController {
  /**
   * POST /api/studio/generate
   *
   * Atomic Generate → Self-Critique → 5-Layer Review → Mint.
   * Returns signed artifact + full security report + verification URL.
   */
  async generate(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        throw new AppError(401, 'User not authenticated', ErrorCode.UNAUTHORIZED);
      }
      if (!req.tenantDb) {
        throw new AppError(500, 'Tenant database not available', ErrorCode.INTERNAL_ERROR);
      }

      const { type, prompt, provider, label } = studioGenerateSchema.parse(req.body);

      const result = await studioService.generateAndMint(req.tenantDb, {
        userId: req.user.id,
        type: type as ArtifactType,
        prompt,
        provider,
        label,
      });

      auditService
        .logArtifactGenerate(req.user.id, result.artifactId, type, req)
        .catch((err) => console.error('Audit log failed:', err));

      const response: ApiResponse = {
        success: true,
        data: result,
      };

      res.status(201).json(response);
    } catch (error) {
      if (req.user) {
        const body = req.body as Record<string, unknown>;
        auditService
          .logArtifactGenerateFailed(
            req.user.id,
            String(body?.type ?? 'unknown'),
            error instanceof Error ? error.message : 'Unknown error',
            req
          )
          .catch((err) => console.error('Audit log failed:', err));
      }
      next(error);
    }
  }

  /**
   * GET /api/studio/verify/:artifactId
   *
   * Public verification endpoint — no auth required.
   * Returns the artifact's signing data and security scan results.
   * Used to power the public verify page.
   */
  async verify(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.tenantDb) {
        throw new AppError(404, 'Artifact not found', ErrorCode.NOT_FOUND);
      }

      const { artifactId } = req.params as { artifactId: string };

      const artifact = await req.tenantDb.artifact.findUnique({
        where: { id: artifactId },
        select: {
          id: true,
          type: true,
          platform: true,
          operation: true,
          publicKey: true,
          signature: true,
          verified: true,
          createdAt: true,
          expiresAt: true,
          reviewRecord: {
            select: {
              id: true,
              status: true,
              riskScore: true,
              securityScan: {
                select: {
                  l1Verdict: true,
                  l5Verdict: true,
                  l2Verdict: true,
                  l3Verdict: true,
                  l4Verdict: true,
                  finalVerdict: true,
                  l1Confidence: true,
                  l5Confidence: true,
                  l2Confidence: true,
                  l3Confidence: true,
                  l4Confidence: true,
                  pipelineMs: true,
                },
              },
            },
          },
        },
      });

      if (!artifact) {
        throw new AppError(404, 'Artifact not found', ErrorCode.NOT_FOUND);
      }

      const now = new Date();
      const isExpired = artifact.expiresAt != null && artifact.expiresAt < now;
      // Re-check the signature from the stored file, not the saved flag
      const signatureValid = await artifactService.verifyArtifact(req.tenantDb, artifactId);

      // Determine badge tier
      const hasFullScan =
        artifact.reviewRecord?.securityScan?.l2Verdict !== null &&
        artifact.reviewRecord?.securityScan?.l2Verdict !== undefined;

      let badge: string;
      if (!artifact.verified) {
        badge = 'REVOKED';
      } else if (!signatureValid) {
        badge = 'INVALID';
      } else if (isExpired) {
        badge = 'EXPIRED';
      } else if (hasFullScan) {
        badge = 'STUDIO_REVIEWED';
      } else {
        badge = 'SIGNED';
      }

      const response: ApiResponse = {
        success: true,
        data: {
          artifactId: artifact.id,
          type: artifact.type,
          platform: artifact.platform,
          operation: artifact.operation,
          publicKey: artifact.publicKey,
          keyId: SignatureService.keyIdFor(artifact.publicKey as string),
          signature: artifact.signature,
          signatureValid,
          verified: artifact.verified && !isExpired && signatureValid,
          mintedAt: artifact.createdAt,
          expiresAt: artifact.expiresAt ?? null,
          isExpired,
          badge,
          review: artifact.reviewRecord
            ? {
                reviewId: artifact.reviewRecord.id,
                status: artifact.reviewRecord.status,
                riskScore: artifact.reviewRecord.riskScore,
                scan: artifact.reviewRecord.securityScan ?? null,
              }
            : null,
        },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/studio/badge/:artifactId.svg
   *
   * Public shields.io-style SVG badge for embedding in README files and documentation.
   * Color: green (VERIFIED), yellow (SIGNED), red (REVOKED or INVALID), grey (NOT_FOUND).
   * No auth required.
   */
  async badge(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      // Strip .svg extension if present
      const artifactId = req.params.artifactId.replace(/\.svg$/, '');

      // Unknown ids have no tenant DB attached and get the "not found" badge
      const artifact = req.tenantDb
        ? await req.tenantDb.artifact.findUnique({
            where: { id: artifactId },
            select: { verified: true, expiresAt: true, reviewRecord: { select: { status: true } } },
          })
        : null;

      const label = 'sealgate';
      let message: string;
      let color: string;

      const signatureValid =
        artifact && artifact.verified && req.tenantDb
          ? await artifactService.verifyArtifact(req.tenantDb, artifactId)
          : false;

      if (!artifact) {
        message = 'not found';
        color = '#9f9f9f';
      } else if (!artifact.verified) {
        message = 'revoked';
        color = '#e05d44';
      } else if (!signatureValid) {
        message = 'invalid';
        color = '#e05d44';
      } else if (artifact.expiresAt != null && artifact.expiresAt < new Date()) {
        message = 'expired';
        color = '#fe7d37';
      } else if (artifact.reviewRecord?.status === 'PASSED') {
        message = 'verified';
        color = '#4c1';
      } else {
        message = 'signed';
        color = '#dfb317';
      }

      const labelWidth = label.length * 6.5 + 10;
      const messageWidth = message.length * 6.5 + 10;
      const totalWidth = labelWidth + messageWidth;

      const svg = `<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="${totalWidth}" height="20" role="img" aria-label="${label}: ${message}">
  <title>${label}: ${message}</title>
  <linearGradient id="s" x2="0" y2="100%">
    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>
    <stop offset="1" stop-opacity=".1"/>
  </linearGradient>
  <clipPath id="r">
    <rect width="${totalWidth}" height="20" rx="3" fill="#fff"/>
  </clipPath>
  <g clip-path="url(#r)">
    <rect width="${labelWidth}" height="20" fill="#555"/>
    <rect x="${labelWidth}" width="${messageWidth}" height="20" fill="${color}"/>
    <rect width="${totalWidth}" height="20" fill="url(#s)"/>
  </g>
  <g fill="#fff" text-anchor="middle" font-family="DejaVu Sans,Verdana,Geneva,sans-serif" font-size="110">
    <text x="${(labelWidth / 2 + 1) * 10}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${(labelWidth - 10) * 10}" lengthAdjust="spacing">${label}</text>
    <text x="${(labelWidth / 2) * 10}" y="140" transform="scale(.1)" textLength="${(labelWidth - 10) * 10}" lengthAdjust="spacing">${label}</text>
    <text x="${(labelWidth + messageWidth / 2 + 1) * 10}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${(messageWidth - 10) * 10}" lengthAdjust="spacing">${message}</text>
    <text x="${(labelWidth + messageWidth / 2) * 10}" y="140" transform="scale(.1)" textLength="${(messageWidth - 10) * 10}" lengthAdjust="spacing">${message}</text>
  </g>
</svg>`;

      res.setHeader('Content-Type', 'image/svg+xml');
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
      res.status(200).send(svg);
    } catch (error) {
      next(error);
    }
  }

  /**
   * GET /api/studio/revoked/:artifactId
   *
   * Public CRL-equivalent endpoint. No auth required.
   * Returns revocation status — safe to call from any client without exposing artifact code.
   */
  async revokedCheck(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.tenantDb) {
        throw new AppError(404, 'Artifact not found', ErrorCode.NOT_FOUND);
      }

      const { artifactId } = req.params as { artifactId: string };

      const artifact = await req.tenantDb.artifact.findUnique({
        where: { id: artifactId },
        select: {
          verified: true,
          createdAt: true,
          expiresAt: true,
        },
      });

      if (!artifact) {
        throw new AppError(404, 'Artifact not found', ErrorCode.NOT_FOUND);
      }

      const revoked = !artifact.verified;
      const isExpired = artifact.expiresAt != null && artifact.expiresAt < new Date();
      const signatureValid = await artifactService.verifyArtifact(req.tenantDb, artifactId);

      const response: ApiResponse = {
        success: true,
        data: {
          artifactId,
          revoked,
          isExpired,
          expiresAt: artifact.expiresAt ?? null,
          signatureValid,
          valid: !revoked && !isExpired && signatureValid,
        },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }

  /**
   * POST /api/studio/revoke/:artifactId
   *
   * Revokes a sealed file. The owner (API key) revokes only their copy. The
   * admin (X-Admin-Secret) also marks the sealed and the submitted content
   * KNOWN_BAD, so identical submissions are blocked: the break-glass control.
   */
  async revoke(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const provided = Buffer.from((req.headers['x-admin-secret'] as string) ?? '');
      const expected = Buffer.from(process.env.ADMIN_SECRET ?? '');
      const valid =
        expected.length > 0 &&
        provided.length === expected.length &&
        timingSafeEqual(provided, expected);
      if (!valid && !req.user) {
        throw new AppError(403, 'Admin secret or owner API key required', ErrorCode.FORBIDDEN);
      }
      if (!req.tenantDb) {
        throw new AppError(404, 'Artifact not found', ErrorCode.NOT_FOUND);
      }

      const { artifactId } = req.params as { artifactId: string };

      const artifact = await req.tenantDb.artifact.findUnique({
        where: { id: artifactId },
        select: { id: true, code: true, verified: true, userId: true },
      });

      if (!artifact) {
        throw new AppError(404, 'Artifact not found', ErrorCode.NOT_FOUND);
      }

      if (!valid && artifact.userId !== req.user!.id) {
        throw new AppError(403, 'You can only revoke your own files', ErrorCode.FORBIDDEN);
      }

      const sha256 = hashArtifact(artifact.code);

      // Only the admin blocks the content itself: an owner revoking their copy
      // must not stop other accounts from sealing the same text
      const blocked = new Set<string>();
      if (valid) {
        // Minting adds provenance, so block the file as it was submitted too:
        // that is what the provenance check (L5) hashes on the next review
        const review = await req.tenantDb.reviewRecord.findUnique({
          where: { mintedId: artifact.id },
          select: { code: true },
        });
        blocked.add(sha256);
        blocked.add(hashArtifact(review?.code ?? withoutProvenance(artifact.code)));
      }
      const tenantDb = req.tenantDb;

      await Promise.all([
        ...[...blocked].map((hash) =>
          fingerprintService.store(tenantDb, {
            sha256: hash,
            verdict: 'KNOWN_BAD',
            source: 'MANUAL_FLAG',
            artifactId: artifact.id,
          })
        ),
        // Mark the artifact itself as unverified
        req.tenantDb.artifact.update({
          where: { id: artifactId },
          data: { verified: false },
        }),
        // Keep the public index in step so /api/verify reports the revocation
        artifactIndexService.markRevoked(artifactId),
      ]);

      // Fire-and-forget webhook notification to artifact owner
      const payload = webhookService.buildRevocationPayload(artifactId, sha256);
      webhookService
        .deliver(artifact.userId, payload)
        .catch((err) => console.error('[Webhook] revocation delivery failed:', err));

      const response: ApiResponse = {
        success: true,
        data: {
          artifactId,
          sha256,
          revoked: true,
          message: valid
            ? 'Artifact fingerprint flagged as KNOWN_BAD. All future identical submissions will be blocked.'
            : 'Your sealed file is revoked.',
        },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }
}

export const studioController = new StudioController();
