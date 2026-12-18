/**
 * Test helper functions
 */

import { User } from '@prisma/client';
import { prisma } from '../src/config/database';
import { PrismaClient as TenantPrismaClient } from '../src/generated/tenantClient';
import { neonService } from '../src/services/neon.service';
import { getRedis, closeRedis } from '../src/config/redis';
import { apiKeyService } from '../src/services/apiKey.service';
import { hashPassword } from '../src/utils/hash';

/**
 * Create a test user
 */
export async function createTestUser(
  overrides?: Partial<User>
): Promise<User & { apiKey: string }> {
  const password = 'TestPass123!';
  const passwordHash = await hashPassword(password);
  const { apiKey, apiKeyHash, apiKeyPrefix } = apiKeyService.issue();

  const user = await prisma.user.create({
    data: {
      email:
        overrides?.email || `test-${Date.now()}-${Math.random().toString(36).slice(2)}@example.com`,
      passwordHash,
      apiKeyHash,
      apiKeyPrefix,
      ...overrides,
    },
  });

  // Register the user's tenant database (falls back to TENANT_DATABASE_URL in tests)
  await neonService.provisionTenant(user.id);

  // The plain key exists only here, as it would in the one response that shows it
  return { ...user, apiKey };
}

/**
 * Clean up test database
 */
let tenantDb: TenantPrismaClient | undefined;

/** Client for the shared test tenant database */
export function getTestTenantDb(): TenantPrismaClient {
  if (!tenantDb) {
    tenantDb = new TenantPrismaClient({ datasourceUrl: process.env.TENANT_DATABASE_URL });
  }
  return tenantDb;
}

export async function cleanupDatabase(): Promise<void> {
  const db = getTestTenantDb();
  await db.$executeRawUnsafe(
    `DO $$ DECLARE r record; BEGIN
       FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP
         EXECUTE 'TRUNCATE TABLE "' || r.tablename || '" CASCADE';
       END LOOP;
     END $$;`
  );
  await prisma.artifactIndex.deleteMany();
  await prisma.auditLog.deleteMany();
  await prisma.user.deleteMany();
  await getRedis()?.flushdb();
}

/** Close every connection the tests opened so Jest can exit cleanly */
export async function closeTestConnections(): Promise<void> {
  await tenantDb?.$disconnect();
  await prisma.$disconnect();
  await closeRedis();
}

/**
 * Mock Anthropic API response
 */
export const mockAnthropicResponse = {
  id: 'msg_test123',
  type: 'message' as const,
  role: 'assistant' as const,
  content: [
    {
      type: 'text' as const,
      text: JSON.stringify({
        name: 'test-skill',
        description: 'A test skill',
        prompt: 'Test prompt',
        version: '1.0.0',
      }),
    },
  ],
  model: 'claude-sonnet-4.5-20250929',
  stop_reason: 'end_turn' as const,
  usage: {
    input_tokens: 100,
    output_tokens: 200,
  },
};
