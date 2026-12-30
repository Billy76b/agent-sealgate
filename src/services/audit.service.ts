import { createHash } from 'crypto';
import { AuditAction, AuditStatus, AuditSeverity, RetentionPolicy } from '@prisma/client';
import { controlPrisma as prisma } from '../config/controlPlane';
import { Request } from 'express';
import { normalizeIp } from './botGate.service';

// Auto-severity per action
const ACTION_SEVERITY: Partial<Record<AuditAction, AuditSeverity>> = {
  [AuditAction.USER_LOGIN_FAILED]: AuditSeverity.WARNING,
  [AuditAction.BRUTE_FORCE_DETECTED]: AuditSeverity.CRITICAL,
  [AuditAction.ACCOUNT_LOCKED]: AuditSeverity.CRITICAL,
  [AuditAction.MALICIOUS_PROMPT_BLOCKED]: AuditSeverity.CRITICAL,
  [AuditAction.SECURITY_SCAN_BLOCKED]: AuditSeverity.CRITICAL,
  [AuditAction.ARTIFACT_TAMPER_DETECTED]: AuditSeverity.CRITICAL,
  [AuditAction.SIGNATURE_VERIFICATION_FAILED]: AuditSeverity.CRITICAL,
  [AuditAction.INVALID_API_KEY]: AuditSeverity.WARNING,
  [AuditAction.RATE_LIMIT_EXCEEDED]: AuditSeverity.WARNING,
  [AuditAction.GEOGRAPHIC_ANOMALY]: AuditSeverity.CRITICAL,
  [AuditAction.ARTIFACT_REVOKED]: AuditSeverity.WARNING,
  [AuditAction.ARTIFACT_REVIEW_FAILED]: AuditSeverity.WARNING,
  [AuditAction.ARTIFACT_GENERATE_FAILED]: AuditSeverity.WARNING,
  [AuditAction.WEBHOOK_FAILED]: AuditSeverity.WARNING,
  [AuditAction.USER_DELETE]: AuditSeverity.WARNING,
};

// Auto-retention per action
const ACTION_RETENTION: Partial<Record<AuditAction, RetentionPolicy>> = {
  [AuditAction.ARTIFACT_REVOKED]: RetentionPolicy.EXTENDED,
  [AuditAction.ARTIFACT_TAMPER_DETECTED]: RetentionPolicy.EXTENDED,
  [AuditAction.SECURITY_SCAN_BLOCKED]: RetentionPolicy.EXTENDED,
  [AuditAction.MALICIOUS_PROMPT_BLOCKED]: RetentionPolicy.EXTENDED,
  [AuditAction.BRUTE_FORCE_DETECTED]: RetentionPolicy.EXTENDED,
  [AuditAction.COMPLIANCE_EXPORT_GENERATED]: RetentionPolicy.EXTENDED,
  [AuditAction.LEGAL_HOLD_SET]: RetentionPolicy.LEGAL_HOLD,
  [AuditAction.USER_DELETE]: RetentionPolicy.EXTENDED,
};

function computeContentHash(fields: {
  userId?: string;
  action: string;
  resource: string;
  resourceId?: string;
  status: string;
  ipAddress?: string;
  metadata?: Record<string, unknown>;
  timestamp: string;
}): string {
  const payload = [
    fields.userId ?? '',
    fields.action,
    fields.resource,
    fields.resourceId ?? '',
    fields.status,
    fields.ipAddress ?? '',
    JSON.stringify(fields.metadata ?? {}),
    fields.timestamp,
  ].join('|');
  return createHash('sha256').update(payload).digest('hex');
}

export class AuditService {
  /**
   * Core log method. Computes a per-entry content hash (tamper detection)
   * and a best-effort chain hash linking to the previous entry.
   * Never throws — audit failures must never crash the app.
   */
  async log(data: {
    userId?: string;
    action: AuditAction;
    resource: string;
    resourceId?: string;
    status: AuditStatus;
    severity?: AuditSeverity;
    ipAddress?: string;
    countryCode?: string;
    userAgent?: string;
    sessionId?: string;
    requestId?: string;
    artifactHash?: string;
    retentionPolicy?: RetentionPolicy;
    legalHold?: boolean;
    metadata?: Record<string, unknown>;
    errorMessage?: string;
  }) {
    try {
      const timestamp = new Date().toISOString();

      const contentHash = computeContentHash({
        userId: data.userId,
        action: data.action,
        resource: data.resource,
        resourceId: data.resourceId,
        status: data.status,
        ipAddress: data.ipAddress,
        metadata: data.metadata,
        timestamp,
      });

      // Best-effort chain link
      let previousLogHash: string | undefined;
      try {
        const last = await prisma.auditLog.findFirst({
          orderBy: { createdAt: 'desc' },
          select: { id: true, contentHash: true },
        });
        if (last?.contentHash) {
          previousLogHash = createHash('sha256')
            .update(`${last.id}:${last.contentHash}`)
            .digest('hex');
        }
      } catch {
        // Non-fatal — chain link skipped
      }

      const severity = data.severity ?? ACTION_SEVERITY[data.action] ?? AuditSeverity.INFO;
      const retentionPolicy =
        data.retentionPolicy ?? ACTION_RETENTION[data.action] ?? RetentionPolicy.STANDARD;

      await prisma.auditLog.create({
        data: {
          userId: data.userId,
          action: data.action,
          resource: data.resource,
          resourceId: data.resourceId,
          status: data.status,
          severity,
          ipAddress: data.ipAddress,
          countryCode: data.countryCode,
          userAgent: data.userAgent,
          sessionId: data.sessionId,
          requestId: data.requestId,
          artifactHash: data.artifactHash,
          contentHash,
          previousLogHash,
          retentionPolicy,
          legalHold: data.legalHold ?? false,
          metadata: data.metadata ? (data.metadata as object) : undefined,
          errorMessage: data.errorMessage,
        },
      });
    } catch (error) {
      console.error('[Audit] Failed to write audit log:', error);
    }
  }

  // ─── Auth ──────────────────────────────────────────────────────────────────

  async logUserRegister(userId: string, email: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.USER_REGISTER,
      resource: 'user',
      resourceId: userId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { email },
    });
  }

  async logUserLogin(userId: string, email: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.USER_LOGIN,
      resource: 'user',
      resourceId: userId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { email },
    });
  }

  async logLoginFailed(email: string, reason: string, req?: Request) {
    await this.log({
      action: AuditAction.USER_LOGIN_FAILED,
      resource: 'auth',
      status: AuditStatus.FAILURE,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { email, reason },
      errorMessage: reason,
    });
  }

  async logUserLogout(userId: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.USER_LOGOUT,
      resource: 'user',
      resourceId: userId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
    });
  }

  async logUserDelete(userId: string, email: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.USER_DELETE,
      resource: 'user',
      resourceId: userId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      requestId: this.getRequestId(req),
      metadata: { email },
    });
  }

  async logApiKeyRotated(userId: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.API_KEY_ROTATED,
      resource: 'user',
      resourceId: userId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
    });
  }

  async logBruteForceDetected(email: string, attemptCount: number, req?: Request) {
    await this.log({
      action: AuditAction.BRUTE_FORCE_DETECTED,
      resource: 'auth',
      status: AuditStatus.BLOCKED,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { email, attemptCount },
      errorMessage: `${attemptCount} failed login attempts from ${this.getIp(req)}`,
    });
  }

  async logAccountLocked(userId: string, reason: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.ACCOUNT_LOCKED,
      resource: 'user',
      resourceId: userId,
      status: AuditStatus.BLOCKED,
      ipAddress: this.getIp(req),
      requestId: this.getRequestId(req),
      metadata: { reason },
      errorMessage: reason,
    });
  }

  // ─── Artifact lifecycle ────────────────────────────────────────────────────

  async logArtifactGenerate(userId: string, artifactId: string, type: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.ARTIFACT_GENERATE,
      resource: 'artifact',
      resourceId: artifactId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { type },
    });
  }

  async logArtifactGenerateFailed(userId: string, type: string, error: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.ARTIFACT_GENERATE_FAILED,
      resource: 'artifact',
      status: AuditStatus.FAILURE,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { type },
      errorMessage: error,
    });
  }

  async logArtifactReview(
    userId: string,
    reviewId: string,
    type: string,
    status: string,
    req?: Request
  ) {
    await this.log({
      userId,
      action: AuditAction.ARTIFACT_REVIEW,
      resource: 'review',
      resourceId: reviewId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { type, reviewStatus: status },
    });
  }

  async logArtifactReviewFailed(userId: string, type: string, error: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.ARTIFACT_REVIEW_FAILED,
      resource: 'review',
      status: AuditStatus.FAILURE,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { type },
      errorMessage: error,
    });
  }

  async logArtifactMint(userId: string, artifactId: string, reviewId: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.ARTIFACT_MINT,
      resource: 'artifact',
      resourceId: artifactId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { reviewId },
    });
  }

  async logArtifactMintFailed(userId: string, reviewId: string, error: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.ARTIFACT_MINT_FAILED,
      resource: 'artifact',
      status: AuditStatus.FAILURE,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { reviewId },
      errorMessage: error,
    });
  }

  async logArtifactRevoked(userId: string, artifactId: string, sha256: string, adminIp: string) {
    await this.log({
      userId,
      action: AuditAction.ARTIFACT_REVOKED,
      resource: 'artifact',
      resourceId: artifactId,
      status: AuditStatus.SUCCESS,
      ipAddress: adminIp,
      artifactHash: sha256,
      metadata: { sha256, revokedBy: 'ADMIN' },
    });
  }

  // ─── Agent identity ────────────────────────────────────────────────────────

  async logAgentRegistered(userId: string, agentId: string, sealHash: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.AGENT_REGISTERED,
      resource: 'agent',
      resourceId: agentId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { sealHash },
    });
  }

  async logAgentResealed(userId: string, agentId: string, sealHash: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.AGENT_RESEALED,
      resource: 'agent',
      resourceId: agentId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { sealHash },
    });
  }

  async logAgentRevoked(
    userId: string,
    agentId: string,
    revokedBy: 'OWNER' | 'ADMIN',
    req?: Request
  ) {
    await this.log({
      userId,
      action: AuditAction.AGENT_REVOKED,
      resource: 'agent',
      resourceId: agentId,
      status: AuditStatus.SUCCESS,
      severity: AuditSeverity.WARNING,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { revokedBy },
    });
  }

  async logAgentKeyRotated(userId: string, agentId: string, keyid: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.AGENT_KEY_ROTATED,
      resource: 'agent',
      resourceId: agentId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { keyid },
    });
  }

  async logAgentKeyRevoked(
    userId: string,
    agentId: string,
    keyid: string,
    revokedBy: 'OWNER' | 'ADMIN',
    req?: Request
  ) {
    await this.log({
      userId,
      action: AuditAction.AGENT_KEY_REVOKED,
      resource: 'agent',
      resourceId: agentId,
      status: AuditStatus.SUCCESS,
      severity: AuditSeverity.WARNING,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { keyid, revokedBy },
    });
  }

  async logArtifactTamperDetected(artifactId: string, sha256: string, req?: Request) {
    await this.log({
      action: AuditAction.ARTIFACT_TAMPER_DETECTED,
      resource: 'artifact',
      resourceId: artifactId,
      status: AuditStatus.BLOCKED,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      artifactHash: sha256,
      metadata: { artifactId, sha256 },
      errorMessage:
        'Artifact fingerprint matches KNOWN_BAD — tampered or malicious artifact blocked',
    });
  }

  async logSignatureVerificationFailed(artifactId: string, req?: Request) {
    await this.log({
      action: AuditAction.SIGNATURE_VERIFICATION_FAILED,
      resource: 'artifact',
      resourceId: artifactId,
      status: AuditStatus.FAILURE,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { artifactId },
      errorMessage: 'Ed25519 signature verification failed — artifact may have been tampered with',
    });
  }

  // ─── Security ──────────────────────────────────────────────────────────────

  async logRateLimitExceeded(userId: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.RATE_LIMIT_EXCEEDED,
      resource: 'rate_limit',
      status: AuditStatus.BLOCKED,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
    });
  }

  async logInvalidApiKey(apiKey: string, req?: Request) {
    await this.log({
      action: AuditAction.INVALID_API_KEY,
      resource: 'auth',
      status: AuditStatus.FAILURE,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { apiKeyPrefix: apiKey.substring(0, 10) },
    });
  }

  async logMaliciousPromptBlocked(userId: string, prompt: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.MALICIOUS_PROMPT_BLOCKED,
      resource: 'security',
      status: AuditStatus.BLOCKED,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { promptLength: prompt.length, promptPrefix: prompt.substring(0, 50) },
      errorMessage: 'Blocked malicious prompt content',
    });
  }

  async logSecurityScanBlocked(
    userId: string,
    reviewId: string,
    findings: Array<{ category: string; severity: string }>,
    req?: Request
  ) {
    await this.log({
      userId,
      action: AuditAction.SECURITY_SCAN_BLOCKED,
      resource: 'review',
      resourceId: reviewId,
      status: AuditStatus.BLOCKED,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: {
        blockingFindings: findings.filter((f) => f.severity === 'HIGH'),
        totalFindings: findings.length,
      },
      errorMessage: `Artifact blocked: ${findings
        .filter((f) => f.severity === 'HIGH')
        .map((f) => f.category)
        .join(', ')}`,
    });
  }

  async logGeographicAnomaly(
    userId: string,
    currentCountry: string,
    previousCountry: string,
    req?: Request
  ) {
    await this.log({
      userId,
      action: AuditAction.GEOGRAPHIC_ANOMALY,
      resource: 'auth',
      status: AuditStatus.BLOCKED,
      ipAddress: this.getIp(req),
      countryCode: currentCountry,
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { currentCountry, previousCountry },
      errorMessage: `API key used from ${currentCountry} — previously used from ${previousCountry}`,
    });
  }

  // ─── Compliance ────────────────────────────────────────────────────────────

  async logComplianceExport(userId: string, artifactId: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.COMPLIANCE_EXPORT_GENERATED,
      resource: 'artifact',
      resourceId: artifactId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      userAgent: req?.headers['user-agent'],
      requestId: this.getRequestId(req),
      metadata: { artifactId, exportedAt: new Date().toISOString() },
    });
  }

  async logLegalHoldSet(userId: string, artifactId: string, reason: string, req?: Request) {
    await this.log({
      userId,
      action: AuditAction.LEGAL_HOLD_SET,
      resource: 'artifact',
      resourceId: artifactId,
      status: AuditStatus.SUCCESS,
      ipAddress: this.getIp(req),
      requestId: this.getRequestId(req),
      legalHold: true,
      retentionPolicy: RetentionPolicy.LEGAL_HOLD,
      metadata: { artifactId, reason },
    });
  }

  // ─── Webhooks ──────────────────────────────────────────────────────────────

  async logWebhookDelivered(userId: string, event: string, url: string) {
    try {
      await this.log({
        userId,
        action: AuditAction.WEBHOOK_DELIVERED,
        resource: 'webhook',
        status: AuditStatus.SUCCESS,
        metadata: { event, urlDomain: new URL(url).hostname },
      });
    } catch {
      /* URL parse failure — skip log */
    }
  }

  async logWebhookFailed(userId: string, event: string, url: string, error: string) {
    try {
      await this.log({
        userId,
        action: AuditAction.WEBHOOK_FAILED,
        resource: 'webhook',
        status: AuditStatus.FAILURE,
        metadata: { event, urlDomain: new URL(url).hostname },
        errorMessage: error,
      });
    } catch {
      /* URL parse failure — skip log */
    }
  }

  // ─── Queries ───────────────────────────────────────────────────────────────

  async getUserAuditLogs(userId: string, limit = 100) {
    return prisma.auditLog.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      take: limit,
    });
  }

  async getArtifactAuditTrail(artifactId: string) {
    return prisma.auditLog.findMany({
      where: { resourceId: artifactId },
      orderBy: { createdAt: 'asc' },
    });
  }

  async getSecurityEvents(hours = 24) {
    const since = new Date(Date.now() - hours * 60 * 60 * 1000);
    return prisma.auditLog.findMany({
      where: {
        status: { in: [AuditStatus.BLOCKED, AuditStatus.FAILURE] },
        createdAt: { gte: since },
      },
      orderBy: { createdAt: 'desc' },
    });
  }

  async getCriticalEvents(hours = 24) {
    const since = new Date(Date.now() - hours * 60 * 60 * 1000);
    return prisma.auditLog.findMany({
      where: { severity: AuditSeverity.CRITICAL, createdAt: { gte: since } },
      orderBy: { createdAt: 'desc' },
    });
  }

  /**
   * Verify hash chain integrity. Returns any entries where the chain is broken.
   * Broken chain = a log entry was modified or deleted after being written.
   */
  async verifyChainIntegrity(limit = 1000) {
    const entries = await prisma.auditLog.findMany({
      orderBy: { createdAt: 'asc' },
      take: limit,
      select: { id: true, contentHash: true, previousLogHash: true, action: true },
    });

    const broken: Array<{ id: string; action: string }> = [];

    for (let i = 1; i < entries.length; i++) {
      const prev = entries[i - 1];
      const curr = entries[i];
      if (!curr.previousLogHash || !prev.contentHash) continue;

      const expected = createHash('sha256').update(`${prev.id}:${prev.contentHash}`).digest('hex');

      if (curr.previousLogHash !== expected) {
        broken.push({ id: curr.id, action: curr.action });
      }
    }

    return { verified: entries.length, broken, intact: broken.length === 0 };
  }

  private getIp(req?: Request): string | undefined {
    if (!req) return undefined;
    // req.ip follows TRUST_PROXY; forwarding headers are never read directly
    return normalizeIp(req.ip || req.socket?.remoteAddress) || undefined;
  }

  private getRequestId(req?: Request): string | undefined {
    return (req?.headers['x-request-id'] as string) ?? undefined;
  }
}

export const auditService = new AuditService();
