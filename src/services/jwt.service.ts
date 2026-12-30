import jwt from 'jsonwebtoken';
import { createId } from '@paralleldrive/cuid2';
import { controlPrisma as prisma } from '../config/controlPlane';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';

function requireSecret(envVar: string): string {
  const value = process.env[envVar];
  if (!value) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error(`${envVar} environment variable is required in production`);
    }
    console.warn(`⚠️  ${envVar} not set. Using insecure default (development only).`);
    return `dev-insecure-${envVar.toLowerCase()}`;
  }
  return value;
}

const JWT_SECRET = requireSecret('JWT_SECRET');
// Require refresh secret at startup (validated even though opaque tokens use DB, not JWT)
requireSecret('JWT_REFRESH_SECRET');

const ACCESS_TOKEN_EXPIRY = '15m'; // 15 minutes

export interface JWTPayload {
  userId: string;
  email: string;
}

export class JWTService {
  /**
   * Generate access token (short-lived)
   */
  generateAccessToken(payload: JWTPayload): string {
    return jwt.sign(payload, JWT_SECRET, {
      expiresIn: ACCESS_TOKEN_EXPIRY,
      issuer: 'sealgate',
    });
  }

  /**
   * Generate refresh token (long-lived)
   */
  async generateRefreshToken(userId: string): Promise<string> {
    const token = createId();
    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + 7); // 7 days

    // Store refresh token in database
    await prisma.refreshToken.create({
      data: {
        userId,
        token,
        expiresAt,
      },
    });

    return token;
  }

  /**
   * Verify access token
   */
  verifyAccessToken(token: string): JWTPayload {
    try {
      const decoded = jwt.verify(token, JWT_SECRET, {
        issuer: 'sealgate',
      }) as JWTPayload;

      return decoded;
    } catch (error) {
      if (error instanceof jwt.TokenExpiredError) {
        throw new AppError(401, 'Access token expired', ErrorCode.UNAUTHORIZED);
      }
      throw new AppError(401, 'Invalid access token', ErrorCode.UNAUTHORIZED);
    }
  }

  /**
   * Verify refresh token
   */
  async verifyRefreshToken(token: string): Promise<string> {
    const refreshToken = await prisma.refreshToken.findUnique({
      where: { token },
    });

    if (!refreshToken) {
      throw new AppError(401, 'Invalid refresh token', ErrorCode.UNAUTHORIZED);
    }

    if (refreshToken.revoked) {
      throw new AppError(401, 'Refresh token revoked', ErrorCode.UNAUTHORIZED);
    }

    if (new Date() > refreshToken.expiresAt) {
      throw new AppError(401, 'Refresh token expired', ErrorCode.UNAUTHORIZED);
    }

    return refreshToken.userId;
  }

  /**
   * Refresh access token using refresh token
   */
  async refreshAccessToken(refreshToken: string): Promise<{
    accessToken: string;
    refreshToken: string;
  }> {
    // Swap the token in one statement so two requests can't both use it
    const { count } = await prisma.refreshToken.updateMany({
      where: { token: refreshToken, revoked: false, expiresAt: { gt: new Date() } },
      data: { revoked: true },
    });
    const stored = await prisma.refreshToken.findUnique({ where: { token: refreshToken } });
    if (count === 0 || !stored) {
      // A swapped or logged-out token coming back is treated as theft
      if (stored?.revoked) await this.revokeAllUserTokens(stored.userId);
      const why = !stored ? 'Invalid' : stored.revoked ? 'revoked' : 'expired';
      const message = why === 'Invalid' ? 'Invalid refresh token' : `Refresh token ${why}`;
      throw new AppError(401, message, ErrorCode.UNAUTHORIZED);
    }
    const userId = stored.userId;

    // Get user details
    const user = await prisma.user.findUnique({
      where: { id: userId },
    });

    if (!user) {
      throw new AppError(404, 'User not found', ErrorCode.NOT_FOUND);
    }

    // Generate new tokens
    const accessToken = this.generateAccessToken({
      userId: user.id,
      email: user.email,
    });

    const newRefreshToken = await this.generateRefreshToken(user.id);

    return {
      accessToken,
      refreshToken: newRefreshToken,
    };
  }

  /**
   * Revoke all refresh tokens and dashboard sessions for a user (logout from
   * all devices)
   */
  async revokeAllUserTokens(userId: string): Promise<void> {
    await prisma.dashboardSession.deleteMany({ where: { userId } });
    await prisma.refreshToken.updateMany({
      where: {
        userId,
        revoked: false,
      },
      data: {
        revoked: true,
      },
    });
  }

  /**
   * Revoke specific refresh token (logout from single device)
   */
  async revokeToken(token: string): Promise<void> {
    // updateMany so logging out with an unknown or already-deleted token is a no-op
    await prisma.refreshToken.updateMany({
      where: { token },
      data: { revoked: true },
    });
  }

  /**
   * Clean up expired tokens (should run periodically)
   */
  async cleanupExpiredTokens(): Promise<void> {
    await prisma.refreshToken.deleteMany({
      where: {
        expiresAt: {
          lt: new Date(),
        },
      },
    });
  }
}

export const jwtService = new JWTService();
