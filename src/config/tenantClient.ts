import { PrismaClient } from '../generated/tenantClient';
import { controlPrisma } from './controlPlane';
import { serverlessDbUrl } from './dbUrl';

// LRU-style cache: userId -> { client, lastUsed }
const clientCache = new Map<string, { client: PrismaClient; lastUsed: number }>();
const IDLE_TTL_MS = 30 * 60 * 1000; // evict after 30 min idle

// Evict idle clients every 5 minutes
setInterval(
  () => {
    const now = Date.now();
    for (const [userId, entry] of clientCache.entries()) {
      if (now - entry.lastUsed > IDLE_TTL_MS) {
        entry.client.$disconnect().catch(() => {});
        clientCache.delete(userId);
      }
    }
  },
  5 * 60 * 1000
).unref();

async function resolveTenantUrl(userId: string): Promise<string> {
  const registry = await (controlPrisma as any).tenantRegistry.findUnique({
    where: { userId },
    select: { databaseUrl: true },
  });
  if (!registry) {
    throw new Error(`No tenant database registered for user ${userId}`);
  }
  return registry.databaseUrl;
}

export async function getTenantClient(userId: string): Promise<PrismaClient> {
  const cached = clientCache.get(userId);
  if (cached) {
    cached.lastUsed = Date.now();
    return cached.client;
  }

  const url = await resolveTenantUrl(userId);
  const client = new PrismaClient({ datasourceUrl: serverlessDbUrl(url) });
  clientCache.set(userId, { client, lastUsed: Date.now() });
  return client;
}

export function evictTenantClient(userId: string): void {
  const entry = clientCache.get(userId);
  if (entry) {
    entry.client.$disconnect().catch(() => {});
    clientCache.delete(userId);
  }
}
