import { Response, NextFunction } from 'express';
import { SignatureService } from '../services/signature.service';
import { generatorService } from '../services/generator.service';
import { usageService } from '../services/usage.service';
import { artifactService } from '../services/artifact.service';
import { generateSchema } from '../utils/validators';
import { AuthenticatedRequest, ApiResponse } from '../types';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';
import { Provider } from '../generated/tenantClient';
import { ProviderName } from '../services/llm';

// Map request provider string to tenant Provider enum
const PROVIDER_MAP: Record<ProviderName, Provider> = {
  anthropic: Provider.ANTHROPIC,
  openai: Provider.OPENAI,
  google: Provider.GOOGLE,
  mistral: Provider.MISTRAL,
};

export class GenerateController {
  async generate(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        throw new AppError(401, 'User not authenticated', ErrorCode.UNAUTHORIZED);
      }
      if (!req.tenantDb) {
        throw new AppError(500, 'Tenant database not available', ErrorCode.INTERNAL_ERROR);
      }

      const { type, prompt, provider: providerName } = generateSchema.parse(req.body);

      const result = await generatorService.generate(type, prompt, providerName);

      // store() signs the artifact (v2, id-bound) — return that exact signature
      // so the client's manifest matches the stored record.
      const stored = await artifactService.store(req.tenantDb, {
        userId: req.user.id,
        type: result.type,
        code: result.code,
        prompt,
        provider: PROVIDER_MAP[result.provider],
        model: result.model,
        tokensUsed: result.tokensUsed,
      });

      await usageService.recordUsage(
        req.tenantDb,
        req.user.id,
        result.type,
        PROVIDER_MAP[result.provider],
        result.model,
        result.tokensUsed
      );

      const response: ApiResponse = {
        success: true,
        data: {
          artifact: {
            ...result,
            artifactId: stored.id,
            userId: req.user.id,
            signature: stored.signature,
            publicKey: stored.publicKey,
            keyId: SignatureService.keyIdFor(stored.publicKey as string),
            ...(stored.pqSignature && {
              signatures: [
                { alg: 'ML-DSA-65', publicKey: stored.pqPublicKey, signature: stored.pqSignature },
              ],
            }),
            signatureVersion: 2,
            timestamp: stored.createdAt.toISOString(),
          },
          // Manifest AI disclosure (EU AI Act Art. 50, CA AB 853, TX TRAIGA)
          aiDisclosure: {
            ai_generated: true,
            generated_by: 'Agent Sealgate',
            provider: result.provider,
            model: result.model,
          },
        },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }
}

export const generateController = new GenerateController();
