import crypto from 'crypto';
import { CookieOptions, Request, Response } from 'express';
import { User } from '@prisma/client';
import { controlPrisma as prisma } from '../config/controlPlane';

/**
 * Dashboard sign-in sessions.
 *
 * The browser gets a random 256-bit token in an httpOnly cookie, so page
 * scripts can't read it, and the database keeps only its SHA-256. A session
 * ends after SESSION_MAX_MS, or after SESSION_IDLE_MS without use. Because
 * every request looks the session up, signing out works at once.
 */
export const SESSION_MAX_MS = 12 * 60 * 60 * 1000;
export const SESSION_IDLE_MS = 60 * 60 * 1000;
/** Don't write lastSeenAt more often than this */
const TOUCH_MS = 60 * 1000;

const isProduction = () => process.env.NODE_ENV === 'production';

/**
 * In production the name starts with __Host-, which makes browsers refuse the
 * cookie unless it is Secure, for this exact host and for the whole site. A
 * sibling subdomain then can't plant a session of its own.
 */
export const sessionCookieName = () =>
  isProduction() ? '__Host-sealgate_dashboard' : 'sealgate_dashboard';

const cookieOptions = (): CookieOptions => ({
  httpOnly: true,
  secure: isProduction(),
  sameSite: 'strict',
  path: '/',
});

const hashToken = (token: string) => crypto.createHash('sha256').update(token).digest('hex');

function tokenFrom(req: Request): string | null {
  const token = req.cookies?.[sessionCookieName()];
  return typeof token === 'string' && /^[A-Za-z0-9_-]{43}$/.test(token) ? token : null;
}

export class DashboardSessionService {
  /** Start a session, ending the one this browser had, and set its cookie. */
  async start(userId: string, req: Request, res: Response, now = new Date()): Promise<Date> {
    await this.end(req, res);
    const token = crypto.randomBytes(32).toString('base64url');
    const expiresAt = new Date(now.getTime() + SESSION_MAX_MS);
    await prisma.$transaction([
      prisma.dashboardSession.deleteMany({ where: { expiresAt: { lte: now } } }),
      prisma.dashboardSession.create({
        data: { tokenHash: hashToken(token), userId, expiresAt, lastSeenAt: now },
      }),
    ]);
    res.cookie(sessionCookieName(), token, { ...cookieOptions(), maxAge: SESSION_MAX_MS });
    return expiresAt;
  }

  /** The signed-in user, or null. */
  async find(req: Request, now = new Date()): Promise<{ user: User; expiresAt: Date } | null> {
    const token = tokenFrom(req);
    if (!token) return null;
    const tokenHash = hashToken(token);
    const session = await prisma.dashboardSession.findUnique({
      where: { tokenHash },
      include: { user: true },
    });
    if (!session) return null;
    const idle = now.getTime() - session.lastSeenAt.getTime();
    if (session.expiresAt <= now || idle > SESSION_IDLE_MS) {
      await prisma.dashboardSession.deleteMany({ where: { tokenHash } });
      return null;
    }
    if (idle > TOUCH_MS) {
      // updateMany: the session may have been signed out in the meantime
      await prisma.dashboardSession.updateMany({ where: { tokenHash }, data: { lastSeenAt: now } });
    }
    return { user: session.user, expiresAt: session.expiresAt };
  }

  /** End this browser's session, if it has one, and clear its cookie. */
  async end(req: Request, res: Response): Promise<void> {
    const token = tokenFrom(req);
    if (token) await prisma.dashboardSession.deleteMany({ where: { tokenHash: hashToken(token) } });
    res.clearCookie(sessionCookieName(), cookieOptions());
  }
}

export const dashboardSessions = new DashboardSessionService();
