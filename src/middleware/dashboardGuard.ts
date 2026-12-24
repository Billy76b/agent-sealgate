import { NextFunction, Request, Response } from 'express';
import { RateLimiterAbstract, RateLimiterMemory, RateLimiterRedis } from 'rate-limiter-flexible';
import { getRedis } from '../config/redis';
import { dashboardSessions } from '../services/dashboardSession.service';
import { comparePassword } from '../utils/hash';
import { AuthenticatedRequest, ErrorCode } from '../types';
import { AppError } from './errorHandler';

export interface DashboardRequest extends AuthenticatedRequest {
  sessionExpiresAt?: Date;
}

function hostOf(origin: string): string | null {
  try {
    return new URL(origin).host;
  } catch {
    return null;
  }
}

/**
 * Only the dashboard's own pages may call its API.
 *
 * SameSite cookies alone don't give that: another subdomain of the same domain
 * counts as the same site, and CORS_ORIGIN often names one. Browsers say where
 * a request comes from in Sec-Fetch-Site, which no page can change. Older
 * browsers send only Origin, which is compared with the address asked for.
 */
export function sameOriginOnly(req: Request, res: Response, next: NextFunction): void {
  // Replies hold account data: never keep them in a cache
  res.setHeader('Cache-Control', 'no-store');
  const reading = req.method === 'GET' || req.method === 'HEAD';
  const site = req.headers['sec-fetch-site'];
  const origin = req.headers.origin;

  let ok: boolean;
  if (site !== undefined) ok = site === 'same-origin' || (reading && site === 'none');
  else if (origin !== undefined) ok = hostOf(origin) === req.headers.host;
  else ok = reading;
  if (!ok) {
    return next(new AppError(403, 'Open the dashboard itself to do this', ErrorCode.FORBIDDEN));
  }
  // A plain HTML form can't send JSON, so this stops forged form posts too
  if (!reading && !req.is('application/json')) {
    return next(new AppError(415, 'Send JSON', ErrorCode.VALIDATION_ERROR));
  }
  next();
}

/** Require a signed-in dashboard session. */
export async function requireSession(
  req: DashboardRequest,
  _res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const session = await dashboardSessions.find(req);
    if (!session) throw new AppError(401, 'Sign in to continue', ErrorCode.UNAUTHORIZED);
    req.user = session.user;
    req.sessionExpiresAt = session.expiresAt;
    next();
  } catch (err) {
    next(err);
  }
}

// Five password tries a minute per account, so a borrowed session can't be
// used to guess the password
const CONFIRM_LIMIT = { keyPrefix: 'rl:dash-confirm', points: 5, duration: 60 };
let confirmLimiter: RateLimiterAbstract | undefined;

export function resetConfirmLimiter(): void {
  confirmLimiter = undefined;
}

/**
 * Changes that can't be undone, or that hand out a new key, need the password
 * again, so an unlocked phone or a borrowed session isn't enough.
 */
export async function confirmPassword(
  req: DashboardRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const user = req.user!;
    if (!confirmLimiter) {
      const redis = getRedis();
      confirmLimiter = redis
        ? new RateLimiterRedis({ storeClient: redis, ...CONFIRM_LIMIT })
        : new RateLimiterMemory(CONFIRM_LIMIT);
    }
    try {
      await confirmLimiter.consume(user.id);
    } catch (rejection) {
      if (rejection instanceof Error) throw rejection;
      res.set('Retry-After', '60');
      throw new AppError(
        429,
        'Too many tries. Wait a minute, then try again.',
        ErrorCode.RATE_LIMIT_EXCEEDED
      );
    }
    const password: unknown = req.body?.password;
    if (typeof password !== 'string' || !(await comparePassword(password, user.passwordHash))) {
      // 403, not 401: the session is fine, so the page must not sign out
      throw new AppError(403, 'That password is not right', ErrorCode.FORBIDDEN);
    }
    next();
  } catch (err) {
    next(err);
  }
}
