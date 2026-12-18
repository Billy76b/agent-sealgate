import crypto from 'crypto';
import { controlPrisma as prisma } from '../config/controlPlane';
import { hashPassword } from '../utils/hash';
import { AppError } from '../middleware/errorHandler';
import { ErrorCode } from '../types';

const TOKEN_EXPIRY_MS = 60 * 60 * 1000; // 1 hour

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}

export class PasswordResetService {
  /**
   * Generate a reset token for the given email.
   * Returns the raw token to include in the email link.
   * Always resolves (no error if email not found — prevents enumeration).
   */
  async createResetToken(email: string): Promise<{ token: string; userId: string } | null> {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user) return null;

    // Invalidate any existing unused tokens for this user
    await prisma.passwordResetToken.deleteMany({
      where: { userId: user.id, usedAt: null },
    });

    const rawToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = hashToken(rawToken);

    await prisma.passwordResetToken.create({
      data: {
        userId: user.id,
        tokenHash,
        expiresAt: new Date(Date.now() + TOKEN_EXPIRY_MS),
      },
    });

    return { token: rawToken, userId: user.id };
  }

  /**
   * Consume a reset token and update the user's password.
   */
  async resetPassword(rawToken: string, newPassword: string): Promise<void> {
    const tokenHash = hashToken(rawToken);

    const record = await prisma.passwordResetToken.findUnique({ where: { tokenHash } });

    if (!record) {
      throw new AppError(400, 'Invalid or expired reset token', ErrorCode.VALIDATION_ERROR);
    }
    if (record.usedAt !== null) {
      throw new AppError(400, 'Reset token has already been used', ErrorCode.VALIDATION_ERROR);
    }
    if (record.expiresAt < new Date()) {
      throw new AppError(400, 'Reset token has expired', ErrorCode.VALIDATION_ERROR);
    }

    const passwordHash = await hashPassword(newPassword);

    await prisma.$transaction([
      prisma.user.update({
        where: { id: record.userId },
        data: { passwordHash },
      }),
      prisma.passwordResetToken.update({
        where: { tokenHash },
        data: { usedAt: new Date() },
      }),
    ]);
  }
}

export const passwordResetService = new PasswordResetService();
