import { Response, NextFunction } from 'express';
import { RateLimiterAbstract, RateLimiterMemory, RateLimiterRedis } from 'rate-limiter-flexible';
import { getRedis } from '../config/redis';
import { AuthenticatedRequest, ErrorCode, ApiResponse, TenantPrismaClient } from '../types';
import { AppError } from './errorHandler';

/**
 * Daily operation limit per user (Generate, Review and Mint each count as 1).
 * Set DAILY_OPERATION_LIMIT=0 to turn the daily limit off.
 */
export const getDailyLimit = (): number => {
  const raw = parseInt(process.env.DAILY_OPERATION_LIMIT || '100', 10);
  return Number.isFinite(raw) && raw >= 0 ? raw : 100;
};

// Request rate limiter: 10 requests per 60 seconds per user, to prevent abuse.
// Uses Redis when REDIS_URL is set, otherwise an in-memory store.
const LIMITER_OPTIONS = { keyPrefix: 'rl:req', points: 10, duration: 60 };
let requestRateLimiter: RateLimiterAbstract | undefined;

export const getRequestRateLimiter = (): RateLimiterAbstract => {
  if (!requestRateLimiter) {
    const redis = getRedis();
    requestRateLimiter = redis
      ? new RateLimiterRedis({ storeClient: redis, ...LIMITER_OPTIONS })
      : new RateLimiterMemory(LIMITER_OPTIONS);
  }
  return requestRateLimiter;
};

/** Forget the current limiter (used by tests and after config changes). */
export const resetRequestRateLimiter = (): void => {
  requestRateLimiter = undefined;
};

// Check daily usage quota — uses tenant DB for usage aggregation
const checkDailyQuota = async (userId: string, db: TenantPrismaClient): Promise<void> => {
  const limit = getDailyLimit();
  if (limit === 0) return;

  const today = new Date();
  today.setHours(0, 0, 0, 0);

  // Aggregate in the DB — one integer back instead of N full records
  const agg = await db.usageRecord.aggregate({
    where: { userId, date: today },
    _sum: { count: true },
  });
  const totalUsage = agg._sum.count ?? 0;

  if (totalUsage >= limit) {
    throw new AppError(
      429,
      `Daily limit reached: ${limit} operations per day. Try again tomorrow.`,
      ErrorCode.RATE_LIMIT_EXCEEDED
    );
  }
};

export const rateLimit = async (
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    if (!req.user) {
      throw new AppError(401, 'User not authenticated', ErrorCode.UNAUTHORIZED);
    }
    if (!req.tenantDb) {
      throw new AppError(500, 'Tenant database not available', ErrorCode.INTERNAL_ERROR);
    }

    const { id: userId } = req.user;

    // Check request rate limit (anti-spam)
    try {
      await getRequestRateLimiter().consume(userId);
    } catch (rateLimiterRes: any) {
      const retryAfter = Math.ceil(rateLimiterRes.msBeforeNext / 1000);
      res.set('Retry-After', String(retryAfter));

      const response: ApiResponse = {
        success: false,
        error: {
          message: 'Too many requests. Please slow down.',
          code: ErrorCode.RATE_LIMIT_EXCEEDED,
        },
      };
      res.status(429).json(response);
      return;
    }

    // Check daily quota using tenant DB
    await checkDailyQuota(userId, req.tenantDb);

    next();
  } catch (error) {
    next(error);
  }
};

// Get usage statistics — requires tenant DB client
export const getUsageStats = async (userId: string, db: TenantPrismaClient) => {
  const today = new Date();
  today.setHours(0, 0, 0, 0);

  const agg = await db.usageRecord.aggregate({
    where: { userId, date: today },
    _sum: { count: true },
  });
  const usedToday = agg._sum.count ?? 0;
  const dailyLimit = getDailyLimit();

  return {
    dailyLimit: dailyLimit === 0 ? null : dailyLimit,
    usedToday,
    remainingToday: dailyLimit === 0 ? null : Math.max(0, dailyLimit - usedToday),
  };
};

// ─── Per-address limits for routes that need no API key ────────────────────

type IpLimitKind = 'public' | 'auth';

const IP_LIMITS: Record<IpLimitKind, { env: string; points: number; keyPrefix: string }> = {
  // Verify, revocation, badge, key directory and agent lookups
  public: { env: 'PUBLIC_RATE_LIMIT', points: 120, keyPrefix: 'rl:pub' },
  // Register, login, refresh and password reset: guess-resistant
  auth: { env: 'AUTH_RATE_LIMIT', points: 10, keyPrefix: 'rl:auth' },
};

const ipLimiters = new Map<IpLimitKind, RateLimiterAbstract | null>();

/** Requests per minute per client address; 0 turns the limit off. */
export const getIpLimit = (kind: IpLimitKind): number => {
  const cfg = IP_LIMITS[kind];
  const raw = parseInt(process.env[cfg.env] ?? String(cfg.points), 10);
  return Number.isFinite(raw) && raw >= 0 ? raw : cfg.points;
};

const getIpLimiter = (kind: IpLimitKind): RateLimiterAbstract | null => {
  if (!ipLimiters.has(kind)) {
    const points = getIpLimit(kind);
    const opts = { keyPrefix: IP_LIMITS[kind].keyPrefix, points, duration: 60 };
    const redis = getRedis();
    ipLimiters.set(
      kind,
      points === 0
        ? null
        : redis
          ? new RateLimiterRedis({ storeClient: redis, ...opts })
          : new RateLimiterMemory(opts)
    );
  }
  return ipLimiters.get(kind) ?? null;
};

/** Forget the per-address limiters (used by tests and after config changes). */
export const resetIpRateLimiters = (): void => {
  ipLimiters.clear();
};

/**
 * Limit requests per client address. The address is req.ip, so set
 * TRUST_PROXY correctly when behind a proxy, or every client shares the
 * proxy's address (see src/config/deploymentCheck.ts).
 */
export const ipRateLimit =
  (kind: IpLimitKind) =>
  async (req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> => {
    const limiter = getIpLimiter(kind);
    if (!limiter) return next();
    try {
      await limiter.consume(req.ip || req.socket.remoteAddress || 'unknown');
      next();
    } catch (rejection: unknown) {
      if (rejection instanceof Error) return next(rejection);
      const wait = (rejection as { msBeforeNext?: number }).msBeforeNext ?? 60_000;
      res.set('Retry-After', String(Math.ceil(wait / 1000)));
      const response: ApiResponse = {
        success: false,
        error: {
          message: 'Too many requests. Please slow down.',
          code: ErrorCode.RATE_LIMIT_EXCEEDED,
        },
      };
      res.status(429).json(response);
    }
  };
