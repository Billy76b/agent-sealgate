import { Response, NextFunction } from 'express';
import { controlPrisma } from '../config/controlPlane';
import { SignatureService, signatureService } from '../services/signature.service';
import { ApiResponse, AuthenticatedRequest } from '../types';
import { artifactService } from '../services/artifact.service';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';

export class VerifyController {
  /**
   * Public artifact verification — no API key required.
   * Queries ArtifactIndex on the control plane so no tenant DB lookup is needed.
   * Returns signature validity + public metadata for any artifact in the registry.
   */
  async verify(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const { artifactId } = req.params;

      const artifact = await (controlPrisma as any).artifactIndex.findUnique({
        where: { id: artifactId },
        select: {
          id: true,
          type: true,
          platform: true,
          operation: true,
          provider: true,
          model: true,
          signature: true,
          publicKey: true,
          verified: true,
          createdAt: true,
          userId: true,
        },
      });

      if (!artifact) {
        throw new AppError(404, 'Artifact not found in registry', ErrorCode.NOT_FOUND);
      }

      // Re-check the signature from the stored file every time, rather than
      // trusting the saved "verified" flag: a record edited in the database
      // (file, owner, timestamp or key) then shows as invalid. The flag still
      // carries revocation. If the owner's records can't be read, say so and
      // report the signature as not valid.
      const issuerTrusted = signatureService.isTrustedPublicKey(artifact.publicKey as string);
      const recomputed = req.tenantDb
        ? await artifactService.verifyArtifact(req.tenantDb, artifactId)
        : null;
      const signatureValid = (artifact.verified as boolean) && issuerTrusted && recomputed === true;

      const response: ApiResponse = {
        success: true,
        data: {
          artifactId: artifact.id,
          type: artifact.type,
          platform: artifact.platform,
          operation: artifact.operation,
          provider: artifact.provider,
          model: artifact.model,
          signatureValid,
          issuerTrusted,
          // 'recomputed': checked from the stored file just now.
          // 'unavailable': the stored file could not be read, so not valid.
          verificationSource: recomputed === null ? 'unavailable' : 'recomputed',
          publicKey: artifact.publicKey,
          keyId: SignatureService.keyIdFor(artifact.publicKey as string),
          registeredAt: artifact.createdAt,
          // Redact code and userId from public response
        },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }
}

export const verifyController = new VerifyController();
