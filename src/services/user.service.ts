import { User } from '@prisma/client';
import { controlPrisma as prisma } from '../config/controlPlane';
import { neonService } from './neon.service';
import { apiKeyService } from './apiKey.service';
import { evictTenantClient } from '../config/tenantClient';

export class UserService {
  async findByEmail(email: string): Promise<User | null> {
    return prisma.user.findUnique({
      where: { email },
    });
  }

  async findByApiKey(apiKey: string): Promise<User | null> {
    return prisma.user.findUnique({
      where: { apiKeyHash: apiKeyService.hash(apiKey) },
    });
  }

  async findById(id: string): Promise<User | null> {
    return prisma.user.findUnique({
      where: { id },
    });
  }

  /** Create a user. The returned apiKey is the only copy; only its hash is stored. */
  async create(data: {
    email: string;
    passwordHash: string;
  }): Promise<{ user: User; apiKey: string }> {
    const { apiKey, apiKeyHash, apiKeyPrefix } = apiKeyService.issue();
    const user = await prisma.user.create({
      data: { email: data.email, passwordHash: data.passwordHash, apiKeyHash, apiKeyPrefix },
    });
    return { user, apiKey };
  }

  /** Replace a user's API key. The old key stops working at once. */
  async rotateApiKey(userId: string): Promise<{ apiKey: string; apiKeyPrefix: string }> {
    const { apiKey, apiKeyHash, apiKeyPrefix } = apiKeyService.issue();
    await prisma.user.update({ where: { id: userId }, data: { apiKeyHash, apiKeyPrefix } });
    return { apiKey, apiKeyPrefix };
  }

  async verifyEmail(userId: string): Promise<User> {
    return prisma.user.update({
      where: { id: userId },
      data: { emailVerified: true },
    });
  }

  // GDPR Art. 17 — Right to erasure
  async deleteAccount(userId: string): Promise<void> {
    // Deprovision tenant DB (Neon branch deletion or registry removal)
    await neonService.deprovisionTenant(userId);

    // Evict the cached tenant client so no stale connections remain
    evictTenantClient(userId);

    // Cascade deletes AuditLog, Subscription, RefreshToken, TenantRegistry,
    // ArtifactIndex via schema onDelete: Cascade
    await prisma.user.delete({
      where: { id: userId },
    });
  }
}

export const userService = new UserService();
