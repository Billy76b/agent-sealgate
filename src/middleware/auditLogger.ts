import { Response, NextFunction } from 'express';
import { auditService } from '../services/audit.service';
import { AuthenticatedRequest } from '../types';

/**
 * Middleware to automatically log API requests
 * Integrates with audit service for comprehensive tracking
 */
export const auditLogger = (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
  // Store original response methods
  const originalJson = res.json.bind(res);
  const originalSend = res.send.bind(res);

  // Track response
  let responseLogged = false;

  const logResponse = async (body: any) => {
    if (responseLogged) return;
    responseLogged = true;

    const isSuccess = res.statusCode >= 200 && res.statusCode < 300;
    const userId = req.user?.id;

    // Log based on route and status
    if (req.path.includes('/generate') && req.method === 'POST') {
      if (isSuccess && body?.data?.artifact) {
        await auditService.logArtifactGenerate(
          userId!,
          body.data.artifact.id || 'unknown',
          body.data.artifact.type,
          req
        );
      } else if (!isSuccess) {
        await auditService.logArtifactGenerateFailed(
          userId || 'unknown',
          req.body?.type || 'unknown',
          body?.error?.message || 'Unknown error',
          req
        );
      }
    }

    // Log rate limit violations
    if (res.statusCode === 429) {
      await auditService.logRateLimitExceeded(userId || 'unknown', req);
    }
  };

  // Override res.json
  res.json = function (body: any) {
    logResponse(body).catch(console.error);
    return originalJson(body);
  };

  // Override res.send
  res.send = function (body: any) {
    logResponse(body).catch(console.error);
    return originalSend(body);
  };

  next();
};
