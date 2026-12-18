import { Request, Response, NextFunction } from 'express';
import { Sanitizer } from '../utils/sanitize';
import { AppError } from './errorHandler';
import { ErrorCode } from '../types';

/**
 * Middleware to validate and sanitize request inputs
 */
export const validateRequest = (req: Request, _res: Response, next: NextFunction): void => {
  try {
    // Check request body size (already limited by express.json middleware)
    // Additional validation for specific fields

    // If this is a generation request, sanitize the prompt
    if (req.body.prompt) {
      const { sanitized, blocked } = Sanitizer.sanitizePrompt(req.body.prompt);

      if (blocked) {
        throw new AppError(
          400,
          'Your prompt contains potentially malicious content. Please revise and try again.',
          ErrorCode.VALIDATION_ERROR
        );
      }

      // Update request body with sanitized prompt
      req.body.prompt = sanitized;
    }

    // Sanitize email if present
    if (req.body.email) {
      req.body.email = Sanitizer.sanitizeEmail(req.body.email);
    }

    next();
  } catch (error) {
    next(error);
  }
};

/**
 * Enforce HTTPS in production
 */
export const enforceHttps = (req: Request, res: Response, next: NextFunction): void => {
  if (process.env.NODE_ENV === 'production') {
    if (req.headers['x-forwarded-proto'] !== 'https') {
      res.status(403).json({
        success: false,
        error: {
          message: 'HTTPS is required',
          code: ErrorCode.FORBIDDEN,
        },
      });
      return;
    }
  }
  next();
};
