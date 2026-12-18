import { Response, NextFunction } from 'express';
import { usageService } from '../services/usage.service';
import { getUsageStats } from '../middleware/rateLimit';
import { AuthenticatedRequest, ApiResponse } from '../types';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';

export class UsageController {
  async getUsage(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        throw new AppError(401, 'User not authenticated', ErrorCode.UNAUTHORIZED);
      }
      if (!req.tenantDb) {
        throw new AppError(500, 'Tenant database not available', ErrorCode.INTERNAL_ERROR);
      }

      const { id: userId } = req.user;

      // Get daily quota stats (uses tenant DB)
      const quotaStats = await getUsageStats(userId, req.tenantDb);

      // Get usage breakdown by type (uses tenant DB)
      const usageByType = await usageService.getUsageByType(req.tenantDb, userId);

      // Get total tokens used today (uses tenant DB)
      const totalTokens = await usageService.getTotalTokens(req.tenantDb, userId);

      const response: ApiResponse = {
        success: true,
        data: {
          ...quotaStats,
          usageByType,
          totalTokensUsed: totalTokens,
        },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }
}

export const usageController = new UsageController();
