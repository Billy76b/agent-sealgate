import Redis from 'ioredis';

/**
 * Optional Redis client.
 *
 * Redis is only used for request rate limiting. When REDIS_URL is not set the
 * app runs without it and keeps rate-limit counters in memory instead, which
 * is fine for a single local instance. Set REDIS_URL when you run more than
 * one instance so they share the counters.
 */
let client: Redis | null | undefined;

export function isRedisConfigured(): boolean {
  return Boolean(process.env.REDIS_URL);
}

export function getRedis(): Redis | null {
  if (client !== undefined) return client;
  const url = process.env.REDIS_URL;
  if (!url) {
    client = null;
    return client;
  }

  const redis = new Redis(url, {
    maxRetriesPerRequest: 3,
    retryStrategy(times) {
      return Math.min(times * 50, 2000);
    },
  });
  redis.on('error', (err) => {
    console.error('Redis Error:', err.message);
  });
  client = redis;
  return client;
}

/** Close the Redis connection if one was opened. */
export async function closeRedis(): Promise<void> {
  const redis = client;
  client = undefined;
  if (redis) await redis.quit().catch(() => undefined);
}
