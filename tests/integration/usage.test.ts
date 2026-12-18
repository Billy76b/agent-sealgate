import request from 'supertest';
import app from '../../src/app';
import { cleanupDatabase, createTestUser, closeTestConnections, getTestTenantDb } from '../helpers';
import { ArtifactType } from '../../src/generated/tenantClient';

describe('Usage API Integration Tests', () => {
  let testUser: any;
  let apiKey: string;

  beforeEach(async () => {
    await cleanupDatabase();
    testUser = await createTestUser();
    apiKey = testUser.apiKey;
  });

  afterAll(async () => {
    await cleanupDatabase();
    await closeTestConnections();
  });

  describe('GET /api/usage', () => {
    it('should return usage statistics', async () => {
      const response = await request(app).get('/api/usage').set('X-API-Key', apiKey).expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data).toHaveProperty('dailyLimit', 5);
      expect(response.body.data).toHaveProperty('usedToday', 0);
      expect(response.body.data).toHaveProperty('remainingToday', 5);
      expect(response.body.data).toHaveProperty('usageByType');
      expect(response.body.data).toHaveProperty('totalTokensUsed');
    });

    it('should show correct usage after generation', async () => {
      // Create usage record
      const today = new Date();
      today.setHours(0, 0, 0, 0);

      await getTestTenantDb().usageRecord.create({
        data: {
          userId: testUser.id,
          date: today,
          artifactType: ArtifactType.SKILL,
          model: 'claude-sonnet-4.5-20250929',
          tokensUsed: 500,
          count: 3,
        },
      });

      const response = await request(app).get('/api/usage').set('X-API-Key', apiKey).expect(200);

      expect(response.body.data.usedToday).toBe(3);
      expect(response.body.data.remainingToday).toBe(2);
      expect(response.body.data.totalTokensUsed).toBe(500);
      expect(response.body.data.usageByType).toHaveLength(1);
      expect(response.body.data.usageByType[0]).toMatchObject({
        type: 'SKILL',
        count: 3,
        tokensUsed: 500,
      });
    });

    it('should reject request without API key', async () => {
      const response = await request(app).get('/api/usage').expect(401);

      expect(response.body.success).toBe(false);
    });
  });
});
