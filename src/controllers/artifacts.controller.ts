import { Response, NextFunction } from 'express';
import { AuthenticatedRequest, ApiResponse } from '../types';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';

export class ArtifactsController {
  async list(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        throw new AppError(401, 'User not authenticated', ErrorCode.UNAUTHORIZED);
      }
      if (!req.tenantDb) {
        throw new AppError(500, 'Tenant database not available', ErrorCode.INTERNAL_ERROR);
      }

      const limit = Math.min(Number(req.query.limit) || 20, 100);

      const artifacts = await req.tenantDb.artifact.findMany({
        where: { userId: req.user.id },
        select: {
          id: true,
          type: true,
          platform: true,
          operation: true,
          provider: true,
          model: true,
          tokensUsed: true,
          verified: true,
          createdAt: true,
        },
        orderBy: { createdAt: 'desc' },
        take: limit,
      });

      const response: ApiResponse = {
        success: true,
        data: { artifacts },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }
}

export const artifactsController = new ArtifactsController();
