import { Request, Response, NextFunction } from 'express';

/**
 * Request logging middleware
 * Logs all incoming requests with timing information
 */
export const requestLogger = (req: Request, res: Response, next: NextFunction): void => {
  const startTime = Date.now();

  // Log request
  const requestInfo = {
    method: req.method,
    path: req.path,
    ip: req.ip,
    userAgent: req.headers['user-agent'],
  };

  console.warn(`→ ${req.method} ${req.path}`, {
    ...requestInfo,
    body: process.env.NODE_ENV === 'development' ? req.body : undefined,
  });

  // Log response
  res.on('finish', () => {
    const duration = Date.now() - startTime;
    const logLevel = res.statusCode >= 400 ? 'error' : 'warn';

    console[logLevel](`← ${req.method} ${req.path} ${res.statusCode} ${duration}ms`);
  });

  next();
};
