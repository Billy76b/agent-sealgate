import { Response, NextFunction } from 'express';
import { jwtService } from '../services/jwt.service';
import { userService } from '../services/user.service';
import { AuthenticatedRequest, ApiResponse, ErrorCode } from '../types';

/**
 * Middleware to authenticate JWT tokens
 * Extracts JWT from Authorization header or cookies
 */
export const authenticateJWT = async (
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    // Try to get token from Authorization header
    let token: string | undefined;
    const authHeader = req.headers.authorization;

    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.substring(7);
    }

    // Fallback to cookie
    if (!token && req.cookies?.accessToken) {
      token = req.cookies.accessToken;
    }

    if (!token) {
      const response: ApiResponse = {
        success: false,
        error: {
          message: 'Access token required',
          code: ErrorCode.UNAUTHORIZED,
        },
      };
      res.status(401).json(response);
      return;
    }

    // Verify token
    const payload = jwtService.verifyAccessToken(token);

    // Get user from database
    const user = await userService.findById(payload.userId);

    if (!user) {
      const response: ApiResponse = {
        success: false,
        error: {
          message: 'User not found',
          code: ErrorCode.UNAUTHORIZED,
        },
      };
      res.status(401).json(response);
      return;
    }

    // Attach user to request
    req.user = user;

    next();
  } catch (error) {
    next(error);
  }
};

/**
 * Optional JWT authentication
 * Attaches user if token is valid, but doesn't fail if missing
 */
export const optionalJWT = async (
  req: AuthenticatedRequest,
  _res: Response,
  next: NextFunction
): Promise<void> => {
  try {
    let token: string | undefined;
    const authHeader = req.headers.authorization;

    if (authHeader && authHeader.startsWith('Bearer ')) {
      token = authHeader.substring(7);
    }

    if (!token && req.cookies?.accessToken) {
      token = req.cookies.accessToken;
    }

    if (token) {
      try {
        const payload = jwtService.verifyAccessToken(token);
        const user = await userService.findById(payload.userId);
        if (user) {
          req.user = user;
        }
      } catch (error) {
        // Ignore errors for optional auth
      }
    }

    next();
  } catch (error) {
    next(error);
  }
};
