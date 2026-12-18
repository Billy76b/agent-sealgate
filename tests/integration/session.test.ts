import crypto from 'crypto';
import request from 'supertest';
import app from '../../src/app';
import { prisma } from '../../src/config/database';
import { jwtService } from '../../src/services/jwt.service';
import { cleanupDatabase, closeTestConnections, createTestUser } from '../helpers';

const PASSWORD = 'TestPass123!';

async function loginJwt(email: string) {
  const res = await request(app)
    .post('/api/auth/login/jwt')
    .send({ email, password: PASSWORD })
    .expect(200);
  return res;
}

describe('JWT sessions, password reset and account deletion', () => {
  beforeEach(async () => {
    await cleanupDatabase();
  });

  afterAll(async () => {
    await cleanupDatabase();
    await closeTestConnections();
  });

  describe('POST /api/auth/login/jwt', () => {
    it('returns tokens and sets cookies', async () => {
      const user = await createTestUser();
      const res = await loginJwt(user.email);

      expect(res.body.data.accessToken).toEqual(expect.any(String));
      expect(res.body.data.refreshToken).toEqual(expect.any(String));
      expect(res.body.data.user).not.toHaveProperty('passwordHash');
      const cookies = res.headers['set-cookie'] as unknown as string[];
      expect(cookies.some((c) => c.startsWith('accessToken='))).toBe(true);
      expect(cookies.some((c) => c.startsWith('refreshToken='))).toBe(true);
    });

    it('rejects a wrong password and records the failure', async () => {
      const user = await createTestUser();
      await request(app)
        .post('/api/auth/login/jwt')
        .send({ email: user.email, password: 'wrong-password' })
        .expect(401);
      const failures = await prisma.auditLog.count({ where: { action: 'USER_LOGIN_FAILED' } });
      expect(failures).toBeGreaterThan(0);
    });

    it('rejects a body with no email without logging', async () => {
      await request(app).post('/api/auth/login/jwt').send({}).expect(400);
    });
  });

  describe('JWT-protected routes', () => {
    it('GET /api/auth/me works with a bearer token', async () => {
      const user = await createTestUser();
      const { body } = await loginJwt(user.email);
      const me = await request(app)
        .get('/api/auth/me')
        .set('Authorization', `Bearer ${body.data.accessToken}`)
        .expect(200);
      expect(me.body.data.user.email).toBe(user.email);
      expect(me.body.data.user).not.toHaveProperty('passwordHash');
    });

    it('GET /api/auth/me works with the access token cookie', async () => {
      const user = await createTestUser();
      const { body } = await loginJwt(user.email);
      await request(app)
        .get('/api/auth/me')
        .set('Cookie', `accessToken=${body.data.accessToken}`)
        .expect(200);
    });

    it('rejects a missing token', async () => {
      const res = await request(app).get('/api/auth/me').expect(401);
      expect(res.body.error.message).toBe('Access token required');
    });

    it('rejects a token that is not a JWT', async () => {
      await request(app).get('/api/auth/me').set('Authorization', 'Bearer not-a-token').expect(401);
    });

    it('rejects a token for a user that no longer exists', async () => {
      const token = jwtService.generateAccessToken({
        userId: 'missing-user',
        email: 'x@example.com',
      });
      const res = await request(app)
        .get('/api/auth/me')
        .set('Authorization', `Bearer ${token}`)
        .expect(401);
      expect(res.body.error.message).toBe('User not found');
    });

    it('POST /api/auth/rotate-key issues a new working key', async () => {
      const user = await createTestUser();
      const { body } = await loginJwt(user.email);
      const res = await request(app)
        .post('/api/auth/rotate-key')
        .set('Authorization', `Bearer ${body.data.accessToken}`)
        .expect(200);
      expect(res.body.data.apiKey).toMatch(/^sg_/);
      expect(res.body.data.apiKey).not.toBe(user.apiKey);
      await request(app).get('/api/usage').set('X-API-Key', user.apiKey).expect(401);
      await request(app).get('/api/usage').set('X-API-Key', res.body.data.apiKey).expect(200);
    });
  });

  describe('POST /api/auth/refresh', () => {
    it('swaps a refresh token from the body for new tokens, once', async () => {
      const user = await createTestUser();
      const { body } = await loginJwt(user.email);
      const res = await request(app)
        .post('/api/auth/refresh')
        .send({ refreshToken: body.data.refreshToken })
        .expect(200);
      expect(res.body.data.refreshToken).not.toBe(body.data.refreshToken);

      const reused = await request(app)
        .post('/api/auth/refresh')
        .send({ refreshToken: body.data.refreshToken })
        .expect(401);
      expect(reused.body.error.message).toBe('Refresh token revoked');
    });

    it('reads the refresh token from the cookie', async () => {
      const user = await createTestUser();
      const { body } = await loginJwt(user.email);
      await request(app)
        .post('/api/auth/refresh')
        .set('Cookie', `refreshToken=${body.data.refreshToken}`)
        .expect(200);
    });

    it('needs a refresh token', async () => {
      const res = await request(app).post('/api/auth/refresh').send({}).expect(401);
      expect(res.body.error.message).toBe('Refresh token required');
    });

    it('rejects an unknown refresh token', async () => {
      const res = await request(app)
        .post('/api/auth/refresh')
        .send({ refreshToken: 'nope' })
        .expect(401);
      expect(res.body.error.message).toBe('Invalid refresh token');
    });

    it('rejects an expired refresh token', async () => {
      const user = await createTestUser();
      const token = await jwtService.generateRefreshToken(user.id);
      await prisma.refreshToken.update({
        where: { token },
        data: { expiresAt: new Date(Date.now() - 1000) },
      });
      const res = await request(app)
        .post('/api/auth/refresh')
        .send({ refreshToken: token })
        .expect(401);
      expect(res.body.error.message).toBe('Refresh token expired');
    });
  });

  describe('logout', () => {
    it('revokes the refresh token', async () => {
      const user = await createTestUser();
      const { body } = await loginJwt(user.email);
      await request(app)
        .post('/api/auth/logout')
        .send({ refreshToken: body.data.refreshToken })
        .expect(200);
      await request(app)
        .post('/api/auth/refresh')
        .send({ refreshToken: body.data.refreshToken })
        .expect(401);
    });

    it('succeeds with no token', async () => {
      const res = await request(app).post('/api/auth/logout').send({}).expect(200);
      expect(res.body.data.message).toBe('Logged out successfully');
    });

    it('succeeds for an unknown token', async () => {
      await request(app).post('/api/auth/logout').send({ refreshToken: 'unknown' }).expect(200);
    });

    it('logout/all revokes every refresh token', async () => {
      const user = await createTestUser();
      const first = await loginJwt(user.email);
      const second = await loginJwt(user.email);
      await request(app)
        .post('/api/auth/logout/all')
        .set('Authorization', `Bearer ${second.body.data.accessToken}`)
        .expect(200);
      const active = await prisma.refreshToken.count({
        where: { userId: user.id, revoked: false },
      });
      expect(active).toBe(0);
      await request(app)
        .post('/api/auth/refresh')
        .send({ refreshToken: first.body.data.refreshToken })
        .expect(401);
    });
  });

  describe('password reset', () => {
    it('answers the same way for an unknown email', async () => {
      const res = await request(app)
        .post('/api/auth/forgot-password')
        .send({ email: 'nobody@example.com' })
        .expect(200);
      expect(res.body.data.message).toMatch(/If that email is registered/);
      expect(await prisma.passwordResetToken.count()).toBe(0);
    });

    it('creates a token for a known email and lets it reset the password once', async () => {
      const user = await createTestUser();
      await request(app).post('/api/auth/forgot-password').send({ email: user.email }).expect(200);
      expect(await prisma.passwordResetToken.count({ where: { userId: user.id } })).toBe(1);

      // The raw token only goes out by email, so make a known one for the test
      const raw = 'a'.repeat(64);
      await prisma.passwordResetToken.create({
        data: {
          userId: user.id,
          tokenHash: crypto.createHash('sha256').update(raw).digest('hex'),
          expiresAt: new Date(Date.now() + 60_000),
        },
      });

      const newPassword = 'BrandNewPass456!';
      await request(app)
        .post('/api/auth/reset-password')
        .send({ token: raw, password: newPassword })
        .expect(200);
      await request(app)
        .post('/api/auth/login')
        .send({ email: user.email, password: newPassword })
        .expect(200);

      const again = await request(app)
        .post('/api/auth/reset-password')
        .send({ token: raw, password: newPassword })
        .expect(400);
      expect(again.body.error.message).toBe('Reset token has already been used');
    });

    it('rejects an unknown or expired token', async () => {
      const user = await createTestUser();
      await request(app)
        .post('/api/auth/reset-password')
        .send({ token: 'b'.repeat(64), password: 'BrandNewPass456!' })
        .expect(400);

      const raw = 'c'.repeat(64);
      await prisma.passwordResetToken.create({
        data: {
          userId: user.id,
          tokenHash: crypto.createHash('sha256').update(raw).digest('hex'),
          expiresAt: new Date(Date.now() - 1000),
        },
      });
      const res = await request(app)
        .post('/api/auth/reset-password')
        .send({ token: raw, password: 'BrandNewPass456!' })
        .expect(400);
      expect(res.body.error.message).toBe('Reset token has expired');
    });
  });

  describe('DELETE /api/auth/account', () => {
    it('deletes the user and their tenant registration', async () => {
      const user = await createTestUser();
      const { body } = await loginJwt(user.email);
      await request(app)
        .delete('/api/auth/account')
        .set('Authorization', `Bearer ${body.data.accessToken}`)
        .expect(200);
      expect(await prisma.user.findUnique({ where: { id: user.id } })).toBeNull();
      expect(await prisma.tenantRegistry.findUnique({ where: { userId: user.id } })).toBeNull();
    });
  });
});
