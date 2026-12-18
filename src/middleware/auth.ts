import { Response, NextFunction } from 'express';
import { authService } from '../services/auth.service';
import { AuthenticatedRequest } from '../types';
import { AppError } from './errorHandler';
import { ErrorCode } from '../types';
import { getTenantClient } from '../config/tenantClient';

export const authenticate = async (
  req: AuthenticatedRequest,
  _res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    // Get API key from header
    const apiKey = req.headers['x-api-key'] as string;

    if (!apiKey) {
      throw new AppError(401, 'API key is required', ErrorCode.UNAUTHORIZED);
    }

    // Validate API key and get user
    const user = await authService.validateApiKey(apiKey);

    // Attach user to request
    req.user = user;

    // Resolve and attach the per-tenant DB client
    req.tenantDb = await getTenantClient(user.id);

    next();
  } catch (error) {
    next(error);
  }
};
