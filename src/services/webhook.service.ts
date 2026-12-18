/**
 * WebhookService
 *
 * Delivers outbound webhook notifications to user-configured URLs
 * when significant artifact events occur (e.g. revocation).
 *
 * Currently supports: artifact.revoked
 *
 * Webhook payloads are signed with HMAC-SHA256 using the user's webhook secret.
 * Receivers should verify: X-Sealgate-Signature == hmac(secret, body)
 */

import { createHmac } from 'crypto';
import { controlPrisma as prisma } from '../config/controlPlane';

export interface WebhookPayload {
  event: string;
  artifactId: string;
  timestamp: string;
  data: Record<string, unknown>;
}

export class WebhookService {
  /**
   * Deliver a webhook event to all registered endpoints for a given user.
   * Failures are logged but never thrown — webhook delivery is best-effort.
   */
  async deliver(userId: string, payload: WebhookPayload): Promise<void> {
    let endpoints: Array<{ url: string; secret: string | null }> = [];

    try {
      // WebhookEndpoint model — may not exist in initial schema, guard gracefully
      endpoints = await (prisma as any).webhookEndpoint.findMany({
        where: { userId, active: true },
        select: { url: true, secret: true },
      });
    } catch {
      // Table doesn't exist yet — silently skip
      return;
    }

    if (!endpoints.length) return;

    const body = JSON.stringify(payload);

    await Promise.allSettled(
      endpoints.map((endpoint) => this.send(endpoint.url, endpoint.secret, body, payload.event))
    );
  }

  private async send(
    url: string,
    secret: string | null,
    body: string,
    event: string
  ): Promise<void> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'X-Sealgate-Event': event,
      'X-Sealgate-Timestamp': new Date().toISOString(),
    };

    if (secret) {
      headers['X-Sealgate-Signature'] =
        `sha256=${createHmac('sha256', secret).update(body).digest('hex')}`;
    }

    try {
      const res = await fetch(url, {
        method: 'POST',
        headers,
        body,
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        console.error(`[Webhook] ${url} returned HTTP ${res.status} for event ${event}`);
      }
    } catch (err) {
      console.error(
        `[Webhook] Failed to deliver ${event} to ${url}:`,
        err instanceof Error ? err.message : err
      );
    }
  }

  /**
   * Build a revocation payload.
   */
  buildRevocationPayload(artifactId: string, sha256: string): WebhookPayload {
    return {
      event: 'artifact.revoked',
      artifactId,
      timestamp: new Date().toISOString(),
      data: {
        sha256,
        reason: 'MANUAL_FLAG',
        message:
          'Artifact fingerprint flagged as KNOWN_BAD. All future identical submissions will be blocked.',
      },
    };
  }
}

export const webhookService = new WebhookService();
