/**
 * NeonService — provisions and deprovisions per-tenant Neon database branches.
 *
 * Each customer gets an isolated Neon branch from a template branch.
 * The branch URL is stored encrypted in TenantRegistry on the control plane.
 *
 * Requires: NEON_API_KEY, NEON_PROJECT_ID, NEON_TEMPLATE_BRANCH_ID env vars.
 * Neon is optional. Without it, every user shares one tenant database:
 * TENANT_DATABASE_URL if set, otherwise the "tenant" schema inside DATABASE_URL,
 * so a single local Postgres is enough to run everything.
 */

import { controlPrisma } from '../config/controlPlane';

const NEON_API = 'https://console.neon.tech/api/v2';

function neonHeaders() {
  return {
    Authorization: `Bearer ${process.env.NEON_API_KEY}`,
    'Content-Type': 'application/json',
  };
}

/**
 * The shared tenant database URL used when Neon is not configured:
 * TENANT_DATABASE_URL, or DATABASE_URL with its schema set to "tenant".
 */
export function sharedTenantDatabaseUrl(): string {
  if (process.env.TENANT_DATABASE_URL) return process.env.TENANT_DATABASE_URL;
  const base = process.env.DATABASE_URL;
  if (!base) throw new Error('DATABASE_URL must be set');
  const url = new URL(base);
  url.searchParams.set('schema', 'tenant');
  return url.toString();
}

export class NeonService {
  private get configured(): boolean {
    return !!(
      process.env.NEON_API_KEY &&
      process.env.NEON_PROJECT_ID &&
      process.env.NEON_TEMPLATE_BRANCH_ID
    );
  }

  /**
   * Provision a tenant DB for a new user.
   * In dev (NEON not configured): writes TENANT_DATABASE_URL or DATABASE_URL as fallback.
   */
  async provisionTenant(userId: string): Promise<void> {
    if (!this.configured) {
      // Self-hosted default: all users share one tenant database
      const url = sharedTenantDatabaseUrl();
      await (controlPrisma as any).tenantRegistry.create({
        data: {
          userId,
          neonBranchId: 'dev-shared',
          databaseUrl: url,
          status: 'ACTIVE',
        },
      });
      return;
    }

    const projectId = process.env.NEON_PROJECT_ID!;
    const templateBranchId = process.env.NEON_TEMPLATE_BRANCH_ID!;

    // Create branch from template
    const branchRes = await fetch(`${NEON_API}/projects/${projectId}/branches`, {
      method: 'POST',
      headers: neonHeaders(),
      body: JSON.stringify({
        endpoints: [{ type: 'read_write' }],
        branch: { parent_id: templateBranchId, name: `tenant-${userId}` },
      }),
    });

    if (!branchRes.ok) {
      const err = await branchRes.text();
      throw new Error(`Neon branch creation failed: ${err}`);
    }

    const { branch, endpoints } = (await branchRes.json()) as {
      branch: { id: string };
      endpoints: { host: string }[];
    };
    const host = endpoints[0].host;

    // Build connection URL (uses same DB name as template)
    const dbName = process.env.NEON_DB_NAME || 'sealgate';
    const dbUser = process.env.NEON_DB_USER || 'sealgate_owner';
    const dbPass = process.env.NEON_DB_PASSWORD || '';
    const databaseUrl = `postgresql://${dbUser}:${dbPass}@${host}/${dbName}?sslmode=require`;

    await (controlPrisma as any).tenantRegistry.create({
      data: {
        userId,
        neonBranchId: branch.id,
        databaseUrl,
        status: 'ACTIVE',
      },
    });
  }

  /**
   * Delete a tenant's Neon branch (GDPR erasure).
   */
  async deprovisionTenant(userId: string): Promise<void> {
    const registry = await (controlPrisma as any).tenantRegistry.findUnique({
      where: { userId },
    });

    if (!registry) return;

    // Mark deleted first so no new clients can connect
    await (controlPrisma as any).tenantRegistry.update({
      where: { userId },
      data: { status: 'DELETED' },
    });

    if (this.configured && registry.neonBranchId !== 'dev-shared') {
      const projectId = process.env.NEON_PROJECT_ID!;
      await fetch(`${NEON_API}/projects/${projectId}/branches/${registry.neonBranchId}`, {
        method: 'DELETE',
        headers: neonHeaders(),
      });
    }

    await (controlPrisma as any).tenantRegistry.delete({ where: { userId } });
  }
}

export const neonService = new NeonService();
