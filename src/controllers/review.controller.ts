import { Response, NextFunction } from 'express';
import { z } from 'zod';
import { reviewService } from '../services/review.service';
import { auditService } from '../services/audit.service';
import { usageService } from '../services/usage.service';
import { reviewSchema } from '../utils/validators';
import { AuthenticatedRequest, ApiResponse } from '../types';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';
import { Platform } from '../generated/tenantClient';
import { getDailyLimit } from '../middleware/rateLimit';

const batchReviewSchema = z.object({
  artifacts: z
    .array(reviewSchema)
    .min(1, 'At least one artifact required')
    .max(20, 'Batch size cannot exceed 20 artifacts'),
});

export class ReviewController {
  async review(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        throw new AppError(401, 'User not authenticated', ErrorCode.UNAUTHORIZED);
      }
      if (!req.tenantDb) {
        throw new AppError(500, 'Tenant database not available', ErrorCode.INTERNAL_ERROR);
      }

      const { type, platform, format, code } = reviewSchema.parse(req.body);

      const { recordId, result } = await reviewService.review(req.tenantDb, {
        userId: req.user.id,
        type,
        platform: platform as Platform,
        code,
        format,
      });

      // Non-blocking audit log
      auditService
        .logArtifactReview(req.user.id, recordId, type, result.status, req)
        .catch((err) => console.error('Audit log failed:', err));

      const response: ApiResponse = {
        success: true,
        data: {
          reviewId: recordId,
          status: result.status,
          riskScore: result.riskScore,
          findings: result.findings,
          summary: result.summary,
        },
      };

      res.status(200).json(response);
    } catch (error) {
      if (req.user) {
        const body = req.body as Record<string, unknown>;
        auditService
          .logArtifactReviewFailed(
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
   * POST /api/review/batch
   *
   * Submit up to 20 artifacts for parallel review. Performs a quota pre-check
   * before running any reviews — if the batch would exceed the daily quota,
   * the entire request is rejected before any LLM cost is incurred.
   */
  async batch(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        throw new AppError(401, 'User not authenticated', ErrorCode.UNAUTHORIZED);
      }
      if (!req.tenantDb) {
        throw new AppError(500, 'Tenant database not available', ErrorCode.INTERNAL_ERROR);
      }

      const { artifacts } = batchReviewSchema.parse(req.body);

      // Pre-check: ensure the user has enough quota for the full batch
      const quota = getDailyLimit();
      const dailyUsed =
        quota === 0 ? 0 : await usageService.getDailyUsage(req.tenantDb, req.user.id);
      const remaining = quota - dailyUsed;

      if (quota !== 0 && artifacts.length > remaining) {
        throw new AppError(
          429,
          `Batch size ${artifacts.length} exceeds remaining daily quota (${remaining} remaining of ${quota})`,
          ErrorCode.RATE_LIMIT_EXCEEDED
        );
      }

      // Run all reviews in parallel
      const results = await Promise.allSettled(
        artifacts.map((artifact) =>
          reviewService.review(req.tenantDb!, {
            userId: req.user!.id,
            type: artifact.type,
            platform: artifact.platform as Platform,
            code: artifact.code,
            format: artifact.format,
          })
        )
      );

      const reviews = results.map((result, i) => {
        if (result.status === 'fulfilled') {
          const { recordId, result: r } = result.value;
          auditService
            .logArtifactReview(req.user!.id, recordId, artifacts[i].type, r.status, req)
            .catch((err) => console.error('Audit log failed:', err));
          return {
            index: i,
            reviewId: recordId,
            status: r.status,
            riskScore: r.riskScore,
            findings: r.findings,
            summary: r.summary,
          };
        } else {
          return {
            index: i,
            error: result.reason instanceof Error ? result.reason.message : 'Review failed',
          };
        }
      });

      const response: ApiResponse = {
        success: true,
        data: { reviews },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }
}

export const reviewController = new ReviewController();
