import { Response, NextFunction } from 'express';
import { SignatureService } from '../services/signature.service';
import { mintService } from '../services/mint.service';
import { auditService } from '../services/audit.service';
import { mintSchema } from '../utils/validators';
import { AuthenticatedRequest, ApiResponse } from '../types';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';

export class MintController {
  async mint(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        throw new AppError(401, 'User not authenticated', ErrorCode.UNAUTHORIZED);
      }
      if (!req.tenantDb) {
        throw new AppError(500, 'Tenant database not available', ErrorCode.INTERNAL_ERROR);
      }

      const { reviewId, label, path, acceptFindings } = mintSchema.parse(req.body);

      const result = await mintService.mint(req.tenantDb, {
        userId: req.user.id,
        reviewId,
        label,
        path,
        acceptFindings,
      });

      // Non-blocking audit log
      auditService
        .logArtifactMint(req.user.id, result.artifactId, result.reviewId, req)
        .catch((err) => console.error('Audit log failed:', err));

      const response: ApiResponse = {
        success: true,
        data: {
          artifact: {
            id: result.artifactId,
            type: result.type,
            platform: result.platform,
            operation: 'mint',
            signature: result.signature,
            publicKey: result.publicKey,
            keyId: SignatureService.keyIdFor(result.publicKey as string),
            signatureVersion: result.signatureVersion,
            timestamp: result.timestamp,
          },
          reviewId: result.reviewId,
          // Save this as <file>.sealgate.json next to a file holding `code`;
          // agent-sealgate-verify and agent-sealgate-scan check it offline.
          manifest: {
            artifactId: result.artifactId,
            signatureVersion: result.signatureVersion,
            code: result.code,
            contentHash: result.contentHash,
            type: result.type,
            userId: result.userId,
            timestamp: result.timestamp,
            ...(result.signatureVersion === 3 && {
              format: result.format,
              platform: result.platform,
              path: result.path,
              review: result.review,
            }),
            signature: result.signature,
            publicKey: result.publicKey,
            keyId: SignatureService.keyIdFor(result.publicKey as string),
            ...(result.signatures && { signatures: result.signatures }),
          },
          mintDisclosure: {
            ai_generated: false,
            verified_by: 'Agent Sealgate',
            review_status: result.review?.status ?? 'PASSED',
          },
        },
      };

      res.status(200).json(response);
    } catch (error) {
      if (req.user) {
        const body = req.body as Record<string, unknown>;
        auditService
          .logArtifactMintFailed(
            req.user.id,
            String(body?.reviewId ?? 'unknown'),
            error instanceof Error ? error.message : 'Unknown error',
            req
          )
          .catch((err) => console.error('Audit log failed:', err));
      }
      next(error);
    }
  }
}

export const mintController = new MintController();
