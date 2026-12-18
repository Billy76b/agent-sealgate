import { Router, Request, Response } from 'express';
import { timingSafeEqual } from 'crypto';
import { controlPrisma as prisma } from '../config/controlPlane';
import { getRedis } from '../config/redis';
import { ApiResponse } from '../types';

const router = Router();

/**
 * Basic health check
 */
router.get('/', (_req: Request, res: Response) => {
  res.status(200).json({
    success: true,
    data: {
      status: 'healthy',
      timestamp: new Date().toISOString(),
      service: 'sealgate',
      version: process.env.npm_package_version || '1.0.0',
    },
  });
});

/**
 * Detailed health check with dependencies
 * Restricted to internal/trusted callers in production via HEALTH_TOKEN
 */
router.get('/detailed', async (req: Request, res: Response) => {
  // Require a secret token in production to prevent internal info leakage
  if (process.env.NODE_ENV === 'production') {
    const provided = Buffer.from((req.headers['x-health-token'] as string) ?? '');
    const expected = Buffer.from(process.env.HEALTH_TOKEN ?? '');
    const valid =
      expected.length > 0 &&
      provided.length === expected.length &&
      timingSafeEqual(provided, expected);
    if (!valid) {
      res.status(403).json({ success: false, error: 'Forbidden' });
      return;
    }
  }

  const dbOk = await prisma.$queryRaw`SELECT 1`.then(() => true).catch(() => false);
  const redis = getRedis();
  // Redis is optional: without REDIS_URL it is reported as "disabled", not as a failure
  const redisCheck: boolean | 'disabled' = redis
    ? await redis
        .ping()
        .then(() => true)
        .catch(() => false)
    : 'disabled';
  const redisOk = redisCheck !== false;
  const memUsage = process.memoryUsage();
  const heapUsedMB = Math.round(memUsage.heapUsed / 1024 / 1024);
  const memOk = heapUsedMB < 500;

  const allHealthy = dbOk && redisOk && memOk;

  const response: ApiResponse = {
    success: allHealthy,
    data: {
      status: allHealthy ? 'healthy' : 'degraded',
      checks: { database: dbOk, redis: redisCheck, memory: memOk },
      memory: { heapUsedMB },
      uptime: `${Math.floor(process.uptime() / 60)} minutes`,
      timestamp: new Date().toISOString(),
    },
  };

  res.status(allHealthy ? 200 : 503).json(response);
});

/**
 * Readiness probe for Kubernetes/Docker
 */
router.get('/ready', async (_req: Request, res: Response) => {
  try {
    await prisma.$queryRaw`SELECT 1`;
    const redis = getRedis();
    if (redis) await redis.ping();
    res.status(200).json({ ready: true });
  } catch (error) {
    res.status(503).json({ ready: false, error: (error as Error).message });
  }
});

/**
 * Liveness probe for Kubernetes/Docker
 */
router.get('/live', (_req: Request, res: Response) => {
  res.status(200).json({ alive: true });
});

export default router;
