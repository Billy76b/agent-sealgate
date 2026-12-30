import { Request, Response, NextFunction } from 'express';
import { authService } from '../services/auth.service';
import { auditService } from '../services/audit.service';
import { jwtService } from '../services/jwt.service';
import { emailService } from '../services/email.service';
import { userService } from '../services/user.service';
import {
  registerSchema,
  loginSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
} from '../utils/validators';
import { passwordResetService } from '../services/passwordReset.service';
import { publicUser } from '../services/apiKey.service';
import { ApiResponse, AuthenticatedRequest } from '../types';

export class AuthController {
  async register(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      // Validate input
      const { email, password } = registerSchema.parse(req.body);

      // Register user
      const { user, apiKey } = await authService.register(email, password);

      // Log successful registration
      await auditService.logUserRegister(user.id, user.email, req);

      // Send welcome email (async, don't wait)
      emailService.sendWelcome(user.email, user.email.split('@')[0]).catch(console.error);

      // The API key is shown here once. Only its hash is stored.
      const response: ApiResponse = {
        success: true,
        data: {
          user: { ...publicUser(user), apiKey },
          apiKeyNotice:
            'Save this API key now. It is stored only as a hash and is not shown again.',
        },
      };

      res.status(201).json(response);
    } catch (error) {
      next(error);
    }
  }

  async login(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      // Validate input
      const { email, password } = loginSchema.parse(req.body);

      // Login user
      const user = await authService.login(email, password);

      // Log successful login
      await auditService.logUserLogin(user.id, user.email, req);

      const response: ApiResponse = {
        success: true,
        data: {
          user: publicUser(user),
        },
      };

      res.status(200).json(response);
    } catch (error) {
      // Log failed login attempt
      const { email } = req.body;
      if (email) {
        await auditService.logLoginFailed(email, (error as Error).message, req);
      }
      next(error);
    }
  }

  /**
   * Login with JWT (for web dashboard)
   */
  async loginWithJWT(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      // Validate input
      const { email, password } = loginSchema.parse(req.body);

      // Login user
      const user = await authService.login(email, password);

      // Log successful login
      await auditService.logUserLogin(user.id, user.email, req);

      // Generate JWT tokens
      const accessToken = jwtService.generateAccessToken({
        userId: user.id,
        email: user.email,
      });

      const refreshToken = await jwtService.generateRefreshToken(user.id);

      const response: ApiResponse = {
        success: true,
        data: {
          user: publicUser(user),
          accessToken,
          refreshToken,
        },
      };

      // Set cookies for web clients
      res.cookie('accessToken', accessToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 15 * 60 * 1000, // 15 minutes
      });

      res.cookie('refreshToken', refreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 7 * 24 * 60 * 60 * 1000, // 7 days
      });

      res.status(200).json(response);
    } catch (error) {
      // Log failed login attempt
      const { email } = req.body;
      if (email) {
        await auditService.logLoginFailed(email, (error as Error).message, req);
      }
      next(error);
    }
  }

  /**
   * Refresh access token
   */
  async refresh(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      // Get refresh token from body or cookie
      let refreshToken = req.body.refreshToken;

      if (!refreshToken && req.cookies?.refreshToken) {
        refreshToken = req.cookies.refreshToken;
      }

      if (!refreshToken) {
        const response: ApiResponse = {
          success: false,
          error: {
            message: 'Refresh token required',
            code: 'UNAUTHORIZED',
          },
        };
        res.status(401).json(response);
        return;
      }

      // Refresh tokens
      const tokens = await jwtService.refreshAccessToken(refreshToken);

      const response: ApiResponse = {
        success: true,
        data: tokens,
      };

      // Update cookies
      res.cookie('accessToken', tokens.accessToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 15 * 60 * 1000,
      });

      res.cookie('refreshToken', tokens.refreshToken, {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'strict',
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }

  /**
   * Logout (revoke refresh token)
   */
  async logout(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const refreshToken = req.body.refreshToken || req.cookies?.refreshToken;

      if (refreshToken) {
        await jwtService.revokeToken(refreshToken);
      }

      // Clear cookies
      res.clearCookie('accessToken');
      res.clearCookie('refreshToken');

      const response: ApiResponse = {
        success: true,
        data: {
          message: 'Logged out successfully',
        },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }

  /**
   * Delete account — GDPR Art. 17 right to erasure
   */
  async deleteAccount(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        const response: ApiResponse = {
          success: false,
          error: { message: 'Authentication required', code: 'UNAUTHORIZED' },
        };
        res.status(401).json(response);
        return;
      }

      // Revoke all tokens before deleting
      await jwtService.revokeAllUserTokens(req.user.id);
      await userService.deleteAccount(req.user.id);

      res.clearCookie('accessToken');
      res.clearCookie('refreshToken');

      const response: ApiResponse = {
        success: true,
        data: { message: 'Account permanently deleted.' },
      };
      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }

  /**
   * Get current user profile (JWT auth)
   */
  async getMe(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        res.status(401).json({
          success: false,
          error: { message: 'Authentication required', code: 'UNAUTHORIZED' },
        });
        return;
      }
      res.status(200).json({ success: true, data: { user: publicUser(req.user) } });
    } catch (error) {
      next(error);
    }
  }

  /**
   * Rotate API key (JWT auth required)
   */
  async rotateApiKey(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        res.status(401).json({
          success: false,
          error: { message: 'Authentication required', code: 'UNAUTHORIZED' },
        });
        return;
      }
      const { apiKey, apiKeyPrefix } = await userService.rotateApiKey(req.user.id);
      res.status(200).json({
        success: true,
        data: {
          apiKey,
          apiKeyPrefix,
          apiKeyNotice:
            'Save this API key now. It is stored only as a hash and is not shown again.',
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * Send password reset email
   */
  async forgotPassword(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { email } = forgotPasswordSchema.parse(req.body);
      const result = await passwordResetService.createResetToken(email);

      // Always send 200 — prevents email enumeration
      if (result) {
        const name = email.split('@')[0];
        emailService.sendPasswordReset(email, name, result.token).catch(console.error);
      }

      res.status(200).json({
        success: true,
        data: { message: 'If that email is registered you will receive a reset link shortly.' },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * Reset password using token from email
   */
  async resetPassword(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { token, password } = resetPasswordSchema.parse(req.body);
      await passwordResetService.resetPassword(token, password);
      res.status(200).json({
        success: true,
        data: {
          message:
            'Password updated. All sessions were signed out and your old API key no longer works. ' +
            'Sign in, then get a new key from POST /api/auth/rotate-key.',
        },
      });
    } catch (error) {
      next(error);
    }
  }

  /**
   * Logout from all devices
   */
  async logoutAll(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      if (!req.user) {
        const response: ApiResponse = {
          success: false,
          error: {
            message: 'Authentication required',
            code: 'UNAUTHORIZED',
          },
        };
        res.status(401).json(response);
        return;
      }

      await jwtService.revokeAllUserTokens(req.user.id);

      // Clear cookies
      res.clearCookie('accessToken');
      res.clearCookie('refreshToken');

      const response: ApiResponse = {
        success: true,
        data: {
          message: 'Logged out from all devices',
        },
      };

      res.status(200).json(response);
    } catch (error) {
      next(error);
    }
  }
}

export const authController = new AuthController();
