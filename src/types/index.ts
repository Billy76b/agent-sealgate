import { Request } from 'express';
import { User } from '@prisma/client';
import { PrismaClient as TenantPrismaClient } from '../generated/tenantClient';

export { TenantPrismaClient };

// Extend Express Request to include authenticated user and tenant DB client
export interface AuthenticatedRequest extends Request {
  user?: User;
  tenantDb?: TenantPrismaClient;
}

// API Response types
export interface ApiResponse<T = unknown> {
  success: boolean;
  data?: T;
  error?: {
    message: string;
    code?: string;
  };
}

// Error codes
export enum ErrorCode {
  UNAUTHORIZED = 'UNAUTHORIZED',
  FORBIDDEN = 'FORBIDDEN',
  NOT_FOUND = 'NOT_FOUND',
  VALIDATION_ERROR = 'VALIDATION_ERROR',
  RATE_LIMIT_EXCEEDED = 'RATE_LIMIT_EXCEEDED',
  INTERNAL_ERROR = 'INTERNAL_ERROR',
  EXTERNAL_API_ERROR = 'EXTERNAL_API_ERROR',
  CONFLICT = 'CONFLICT',
}
