// Health routes with the database and Redis mocked.

const queryRaw = jest.fn();
const ping = jest.fn();
let redisClient: { ping: jest.Mock } | null = null;

jest.mock('../../src/config/controlPlane', () => ({
  controlPrisma: { $queryRaw: (...args: unknown[]) => queryRaw(...args) },
}));
jest.mock('../../src/config/redis', () => ({
  getRedis: () => redisClient,
}));

import express from 'express';
import request from 'supertest';
import healthRoutes from '../../src/routes/health.routes';

const app = express();
app.use('/health', healthRoutes);

const savedEnv = { NODE_ENV: process.env.NODE_ENV, HEALTH_TOKEN: process.env.HEALTH_TOKEN };

beforeEach(() => {
  jest.clearAllMocks();
  queryRaw.mockResolvedValue([{ 1: 1 }]);
  ping.mockResolvedValue('PONG');
  redisClient = null;
  // Pin the heap reading: a long test run can pass the 500 MB limit by itself
  jest.spyOn(process, 'memoryUsage').mockReturnValue({
    ...process.memoryUsage(),
    heapUsed: 100 * 1024 * 1024,
  });
});

afterEach(() => {
  jest.restoreAllMocks();
  process.env.NODE_ENV = savedEnv.NODE_ENV;
  if (savedEnv.HEALTH_TOKEN === undefined) delete process.env.HEALTH_TOKEN;
  else process.env.HEALTH_TOKEN = savedEnv.HEALTH_TOKEN;
});

describe('health routes', () => {
  it('GET / is healthy', async () => {
    const res = await request(app).get('/health');
    expect(res.status).toBe(200);
    expect(res.body.data.status).toBe('healthy');
  });

  it('GET /live is alive', async () => {
    const res = await request(app).get('/health/live');
    expect(res.body).toEqual({ alive: true });
  });

  it('GET /detailed reports Redis as disabled when not configured', async () => {
    const res = await request(app).get('/health/detailed');
    expect(res.status).toBe(200);
    expect(res.body.data.checks).toMatchObject({ database: true, redis: 'disabled' });
  });

  it('GET /detailed pings Redis when configured', async () => {
    redisClient = { ping };
    const res = await request(app).get('/health/detailed');
    expect(res.status).toBe(200);
    expect(res.body.data.checks.redis).toBe(true);
  });

  it('GET /detailed is degraded when Redis or the database fails', async () => {
    redisClient = { ping: jest.fn().mockRejectedValue(new Error('down')) };
    queryRaw.mockRejectedValue(new Error('db down'));
    const res = await request(app).get('/health/detailed');
    expect(res.status).toBe(503);
    expect(res.body.data.status).toBe('degraded');
    expect(res.body.data.checks).toMatchObject({ database: false, redis: false });
  });

  it('GET /detailed needs the health token in production', async () => {
    process.env.NODE_ENV = 'production';
    process.env.HEALTH_TOKEN = 'secret-token';
    expect((await request(app).get('/health/detailed')).status).toBe(403);
    expect(
      (await request(app).get('/health/detailed').set('x-health-token', 'wrong-token!')).status
    ).toBe(403);
    expect((await request(app).get('/health/detailed').set('x-health-token', 'nope')).status).toBe(
      403
    );
    const ok = await request(app).get('/health/detailed').set('x-health-token', 'secret-token');
    expect(ok.status).toBe(200);
  });

  it('GET /detailed refuses everyone in production when no token is set', async () => {
    process.env.NODE_ENV = 'production';
    delete process.env.HEALTH_TOKEN;
    expect((await request(app).get('/health/detailed').set('x-health-token', '')).status).toBe(403);
  });

  it('GET /ready checks the database and Redis', async () => {
    expect((await request(app).get('/health/ready')).body).toEqual({ ready: true });
    redisClient = { ping };
    expect((await request(app).get('/health/ready')).status).toBe(200);
    expect(ping).toHaveBeenCalled();
    queryRaw.mockRejectedValue(new Error('db down'));
    const res = await request(app).get('/health/ready');
    expect(res.status).toBe(503);
    expect(res.body).toEqual({ ready: false, error: 'db down' });
  });
});
