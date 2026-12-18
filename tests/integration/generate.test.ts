import request from 'supertest';
import app from '../../src/app';
import { cleanupDatabase, createTestUser, closeTestConnections, getTestTenantDb } from '../helpers';

const mockGenerate = jest.fn();

// Mock the LLM provider layer so no real API calls are made
jest.mock('../../src/services/llm', () => ({
  getProvider: jest.fn(() => ({
    name: 'anthropic',
    getModel: () => 'claude-opus-5-5',
    generate: mockGenerate,
  })),
  ProviderName: {},
}));

describe('Generate API Integration Tests', () => {
  let testUser: any;
  let apiKey: string;

  beforeEach(async () => {
    await cleanupDatabase();
    testUser = await createTestUser();
    apiKey = testUser.apiKey;

    mockGenerate.mockResolvedValue({
      text: JSON.stringify({
        name: 'test-skill',
        description: 'A test skill',
        prompt: 'Test prompt',
        version: '1.0.0',
      }),
      inputTokens: 100,
      outputTokens: 200,
      model: 'claude-sonnet-4.5-20250929',
    });
  });

  afterAll(async () => {
    await cleanupDatabase();
    await closeTestConnections();
  });

  describe('POST /api/generate', () => {
    it('should generate a SKILL artifact', async () => {
      const response = await request(app)
        .post('/api/generate')
        .set('X-API-Key', apiKey)
        .send({ type: 'SKILL', prompt: 'Create a skill to analyze code complexity' })
        .expect(200);

      expect(response.body.success).toBe(true);
      expect(response.body.data.artifact).toHaveProperty('type', 'SKILL');
      expect(response.body.data.artifact).toHaveProperty('code');
      expect(response.body.data.artifact).toHaveProperty('model');
      expect(response.body.data.artifact).toHaveProperty('tokensUsed', 300);
      expect(response.body.data.aiDisclosure.ai_generated).toBe(true);

      expect(() => JSON.parse(response.body.data.artifact.code)).not.toThrow();
    });

    it('should accept an explicit provider field', async () => {
      const response = await request(app)
        .post('/api/generate')
        .set('X-API-Key', apiKey)
        .send({ type: 'SKILL', prompt: 'Create a test skill', provider: 'anthropic' })
        .expect(200);

      expect(response.body.success).toBe(true);
    });

    it('should generate all artifact types', async () => {
      const types = ['SLASH_COMMAND', 'SUB_AGENT', 'MCP_SERVER', 'SKILL'];

      for (const type of types) {
        const response = await request(app)
          .post('/api/generate')
          .set('X-API-Key', apiKey)
          .send({ type, prompt: `Create a ${type} for testing` })
          .expect(200);

        expect(response.body.data.artifact.type).toBe(type);
      }
    });

    it('should reject request without API key', async () => {
      const response = await request(app)
        .post('/api/generate')
        .send({ type: 'SKILL', prompt: 'Create a skill' })
        .expect(401);

      expect(response.body.success).toBe(false);
    });

    it('should reject request with invalid API key', async () => {
      const response = await request(app)
        .post('/api/generate')
        .set('X-API-Key', 'wm_invalid_key')
        .send({ type: 'SKILL', prompt: 'Create a skill' })
        .expect(401);

      expect(response.body.success).toBe(false);
    });

    it('should reject invalid artifact type', async () => {
      const response = await request(app)
        .post('/api/generate')
        .set('X-API-Key', apiKey)
        .send({ type: 'INVALID_TYPE', prompt: 'Create something' })
        .expect(400);

      expect(response.body.success).toBe(false);
    });

    it('should reject invalid provider', async () => {
      const response = await request(app)
        .post('/api/generate')
        .set('X-API-Key', apiKey)
        .send({ type: 'SKILL', prompt: 'Create a skill', provider: 'badprovider' })
        .expect(400);

      expect(response.body.success).toBe(false);
    });

    it('should reject prompt with blocked keywords', async () => {
      const response = await request(app)
        .post('/api/generate')
        .set('X-API-Key', apiKey)
        .send({ type: 'SKILL', prompt: 'Create a skill that uses eval() to execute code' })
        .expect(400);

      expect(response.body.success).toBe(false);
      expect(response.body.error.message).toContain('malicious content');
    });

    it('should track usage after generation', async () => {
      await request(app)
        .post('/api/generate')
        .set('X-API-Key', apiKey)
        .send({ type: 'SKILL', prompt: 'Create a test skill' })
        .expect(200);

      const usage = await getTestTenantDb().usageRecord.findFirst({
        where: { userId: testUser.id },
      });

      expect(usage).toBeTruthy();
      expect(usage?.count).toBe(1);
      expect(usage?.tokensUsed).toBe(300);
    });
  });
});
