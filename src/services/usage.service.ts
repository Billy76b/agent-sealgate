import { ArtifactType, Provider } from '../generated/tenantClient';
import { TenantPrismaClient } from '../types';

export class UsageService {
  async recordUsage(
    db: TenantPrismaClient,
    userId: string,
    artifactType: ArtifactType,
    provider: Provider,
    model: string,
    tokensUsed: number
  ): Promise<void> {
    const today = new Date();
    today.setHours(0, 0, 0, 0);

    await db.usageRecord.upsert({
      where: {
        userId_date_artifactType: {
          userId,
          date: today,
          artifactType,
        },
      },
      update: {
        count: { increment: 1 },
        tokensUsed: { increment: tokensUsed },
        provider,
        model,
      },
      create: {
        userId,
        date: today,
        artifactType,
        provider,
        model,
        tokensUsed,
        count: 1,
      },
    });
  }

  async getDailyUsage(db: TenantPrismaClient, userId: string, date?: Date): Promise<number> {
    const targetDate = date || new Date();
    targetDate.setHours(0, 0, 0, 0);

    const agg = await db.usageRecord.aggregate({
      where: { userId, date: targetDate },
      _sum: { count: true },
    });
    return agg._sum.count ?? 0;
  }

  async getUsageByType(db: TenantPrismaClient, userId: string, date?: Date) {
    const targetDate = date || new Date();
    targetDate.setHours(0, 0, 0, 0);

    const records = await db.usageRecord.findMany({
      where: { userId, date: targetDate },
    });

    return records.map((record) => ({
      type: record.artifactType,
      count: record.count,
      tokensUsed: record.tokensUsed,
      provider: record.provider,
      model: record.model,
    }));
  }

  async getTotalTokens(db: TenantPrismaClient, userId: string, date?: Date): Promise<number> {
    const targetDate = date || new Date();
    targetDate.setHours(0, 0, 0, 0);

    const agg = await db.usageRecord.aggregate({
      where: { userId, date: targetDate },
      _sum: { tokensUsed: true },
    });
    return agg._sum.tokensUsed ?? 0;
  }
}

export const usageService = new UsageService();
