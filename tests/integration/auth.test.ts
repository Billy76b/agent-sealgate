import request from 'supertest';
import app from '../../src/app';
import { prisma } from '../../src/config/database';
import { resetIpRateLimiters } from '../../src/middleware/rateLimit';
import { cleanupDatabase, closeTestConnections } from '../helpers';

describe('Auth API Integration Tests', () => {
  beforeEach(async () => {
    await cleanupDatabase();
  });

  afterAll(async () => {
    await cleanupDatabase();
    await closeTestConnections();
  });

  describe('POST /api/auth/register', () => {
    it('should register a new user', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({
          email: 'test@example.com',
          password: 'SecurePass123!',
        })
        .expect(201);

      expect(response.body.success).toBe(true);
      expect(response.body.data.user).toHaveProperty('id');
      expect(response.body.data.user).toHaveProperty('email', 'test@example.com');
      expect(response.body.data.user).toHaveProperty('apiKey');
      expect(response.body.data.user).not.toHaveProperty('passwordHash');
      expect(response.body.data.user).not.toHaveProperty('apiKeyHash');
    });

    it('should issue an API key that works right away', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({ email: 'keycheck@example.com', password: 'SecurePass123!' })
        .expect(201);

      const { apiKey, apiKeyPrefix } = response.body.data.user;
      expect(apiKey).toMatch(/^sg_[A-Za-z0-9_-]{43}$/);
      expect(apiKey.startsWith(apiKeyPrefix)).toBe(true);

      await request(app).get('/api/usage').set('X-API-Key', apiKey).expect(200);
    });

    it('stores only a hash of the API key', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({ email: 'hashcheck@example.com', password: 'SecurePass123!' })
        .expect(201);
      const { apiKey } = response.body.data.user;
      const row = await prisma.user.findUnique({ where: { email: 'hashcheck@example.com' } });
      expect(JSON.stringify(row)).not.toContain(apiKey);
      expect(row?.apiKeyHash).toMatch(/^[0-9a-f]{64}$/);
    });

    it('should reject duplicate email registration', async () => {
      // Register first user
      await request(app).post('/api/auth/register').send({
        email: 'test@example.com',
        password: 'SecurePass123!',
      });

      // Try to register again
      const response = await request(app)
        .post('/api/auth/register')
        .send({
          email: 'test@example.com',
          password: 'DifferentPass123!',
        })
        .expect(409);

      expect(response.body.success).toBe(false);
      expect(response.body.error.message).toContain('already exists');
    });

    it('should reject invalid email', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({
          email: 'not-an-email',
          password: 'SecurePass123!',
        })
        .expect(400);

      expect(response.body.success).toBe(false);
    });

    it('should reject weak password', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({
          email: 'test@example.com',
          password: 'weak',
        })
        .expect(400);

      expect(response.body.success).toBe(false);
    });

    it('should sanitize email input', async () => {
      const response = await request(app)
        .post('/api/auth/register')
        .send({
          email: '  TEST@EXAMPLE.COM  ',
          password: 'SecurePass123!',
        })
        .expect(201);

      expect(response.body.data.user.email).toBe('test@example.com');
    });
  });

  describe('POST /api/auth/login', () => {
    beforeEach(async () => {
      // Create a test user
      await request(app).post('/api/auth/register').send({
        email: 'test@example.com',
        password: 'SecurePass123!',
      });
    });

    it('should login with valid credentials', async () => {
      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: 'test@example.com',
          password: 'SecurePass123!',
        })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data.user).toHaveProperty('email', 'test@example.com');
      // The key itself is never shown again after registration
      expect(response.body.data.user).not.toHaveProperty('apiKey');
      expect(response.body.data.user).not.toHaveProperty('apiKeyHash');
      expect(response.body.data.user.apiKeyPrefix).toMatch(/^sg_/);
    });

    it('should reject invalid email', async () => {
      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: 'wrong@example.com',
          password: 'SecurePass123!',
        })
        .expect(401);

      expect(response.body.success).toBe(false);
      expect(response.body.error.message).toContain('Invalid credentials');
    });

    it('should reject invalid password', async () => {
      const response = await request(app)
        .post('/api/auth/login')
        .send({
          email: 'test@example.com',
          password: 'WrongPassword123!',
        })
        .expect(401);

      expect(response.body.success).toBe(false);
    });
  });

  describe('POST /api/auth/rotate-key', () => {
    it('issues a new key once, and the old key stops working', async () => {
      const reg = await request(app)
        .post('/api/auth/register')
        .send({ email: 'rotate@example.com', password: 'SecurePass123!' })
        .expect(201);
      const oldKey = reg.body.data.user.apiKey;
      const login = await request(app)
        .post('/api/auth/login/jwt')
        .send({ email: 'rotate@example.com', password: 'SecurePass123!' })
        .expect(200);
      const token = login.body.data.accessToken;

      const rotated = await request(app)
        .post('/api/auth/rotate-key')
        .set('Authorization', `Bearer ${token}`)
        .expect(200);
      const newKey = rotated.body.data.apiKey;
      expect(newKey).not.toBe(oldKey);
      expect(newKey.startsWith(rotated.body.data.apiKeyPrefix)).toBe(true);

      await request(app).get('/api/usage').set('X-API-Key', oldKey).expect(401);
      await request(app).get('/api/usage').set('X-API-Key', newKey).expect(200);

      const me = await request(app)
        .get('/api/auth/me')
        .set('Authorization', `Bearer ${token}`)
        .expect(200);
      expect(me.body.data.user.apiKeyPrefix).toBe(rotated.body.data.apiKeyPrefix);
      expect(me.body.data.user).not.toHaveProperty('apiKeyHash');
      expect(me.body.data.user).not.toHaveProperty('passwordHash');
    });

    it('needs a signed-in user', async () => {
      await request(app).post('/api/auth/rotate-key').expect(401);
    });
  });
  describe('per-address rate limits', () => {
    afterEach(() => {
      process.env.AUTH_RATE_LIMIT = '0';
      process.env.PUBLIC_RATE_LIMIT = '0';
      resetIpRateLimiters();
    });

    it('slows down repeated login attempts from one address', async () => {
      process.env.AUTH_RATE_LIMIT = '3';
      resetIpRateLimiters();
      const attempt = () =>
        request(app)
          .post('/api/auth/login')
          .send({ email: 'nobody@example.com', password: 'wrong-password' });
      for (let i = 0; i < 3; i++) expect((await attempt()).status).toBe(401);
      const blocked = await attempt().expect(429);
      expect(blocked.headers['retry-after']).toBeDefined();
      expect(blocked.body.error.code).toBe('RATE_LIMIT_EXCEEDED');
    });

    it('limits the public check endpoints, and 0 turns a limit off', async () => {
      process.env.PUBLIC_RATE_LIMIT = '2';
      resetIpRateLimiters();
      await request(app).get('/api/keys').expect(200);
      await request(app).get('/api/agents/revoked').expect(200);
      await request(app).get('/api/verify/nope').expect(429);

      process.env.PUBLIC_RATE_LIMIT = '0';
      resetIpRateLimiters();
      for (let i = 0; i < 5; i++) await request(app).get('/api/keys').expect(200);
    });
  });
});
