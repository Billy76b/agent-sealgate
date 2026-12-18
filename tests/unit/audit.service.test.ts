// Unit tests for the audit log service with the database mocked.

const findFirst = jest.fn();
const create = jest.fn();
const findMany = jest.fn();

jest.mock('../../src/config/controlPlane', () => ({
  controlPrisma: { auditLog: { findFirst, create, findMany } },
}));

import { createHash } from 'crypto';
import { Request } from 'express';
import { AuditService } from '../../src/services/audit.service';

const svc = new AuditService();

function fakeReq(headers: Record<string, string> = {}, remoteAddress?: string): Request {
  return { headers, socket: { remoteAddress } } as unknown as Request;
}

beforeEach(() => {
  jest.clearAllMocks();
  findFirst.mockResolvedValue(null);
  create.mockResolvedValue({});
  findMany.mockResolvedValue([]);
});

function lastData() {
  return create.mock.calls[create.mock.calls.length - 1][0].data;
}

describe('AuditService.log', () => {
  it('writes a content hash, default severity and retention', async () => {
    await svc.log({ action: 'USER_LOGIN', resource: 'auth', status: 'SUCCESS' } as never);
    const d = lastData();
    expect(d.contentHash).toMatch(/^[0-9a-f]{64}$/);
    expect(d.severity).toBe('INFO');
    expect(d.retentionPolicy).toBe('STANDARD');
    expect(d.previousLogHash).toBeUndefined();
    expect(d.legalHold).toBe(false);
    expect(d.metadata).toBeUndefined();
  });

  it('links to the previous entry', async () => {
    findFirst.mockResolvedValue({ id: 'a1', contentHash: 'h1' });
    await svc.log({
      action: 'USER_LOGIN',
      resource: 'auth',
      status: 'SUCCESS',
      metadata: { x: 1 },
    } as never);
    const expected = createHash('sha256').update('a1:h1').digest('hex');
    expect(lastData().previousLogHash).toBe(expected);
    expect(lastData().metadata).toEqual({ x: 1 });
  });

  it('skips the chain link when the lookup fails', async () => {
    findFirst.mockRejectedValue(new Error('db down'));
    await svc.log({ action: 'USER_LOGIN', resource: 'auth', status: 'SUCCESS' } as never);
    expect(lastData().previousLogHash).toBeUndefined();
  });

  it('never throws when the write fails', async () => {
    const spy = jest.spyOn(console, 'error').mockImplementation(() => undefined);
    create.mockRejectedValue(new Error('write failed'));
    await expect(
      svc.log({ action: 'USER_LOGIN', resource: 'auth', status: 'SUCCESS' } as never)
    ).resolves.toBeUndefined();
    expect(spy).toHaveBeenCalled();
    spy.mockRestore();
  });

  it('honours explicit severity, retention and legal hold', async () => {
    await svc.log({
      action: 'USER_LOGIN',
      resource: 'auth',
      status: 'SUCCESS',
      severity: 'CRITICAL',
      retentionPolicy: 'LEGAL_HOLD',
      legalHold: true,
    } as never);
    expect(lastData()).toMatchObject({
      severity: 'CRITICAL',
      retentionPolicy: 'LEGAL_HOLD',
      legalHold: true,
    });
  });
});

describe('AuditService helpers', () => {
  const req = fakeReq({
    'x-forwarded-for': '1.2.3.4, 5.6.7.8',
    'user-agent': 'ua',
    'x-request-id': 'r1',
  });

  const calls: Array<[string, () => Promise<void>, Record<string, unknown>]> = [
    ['register', () => svc.logUserRegister('u', 'e@x.test', req), { action: 'USER_REGISTER' }],
    ['login', () => svc.logUserLogin('u', 'e@x.test', req), { action: 'USER_LOGIN' }],
    [
      'login failed',
      () => svc.logLoginFailed('e@x.test', 'bad', req),
      { action: 'USER_LOGIN_FAILED', severity: 'WARNING' },
    ],
    ['logout', () => svc.logUserLogout('u', req), { action: 'USER_LOGOUT' }],
    [
      'delete',
      () => svc.logUserDelete('u', 'e@x.test', req),
      { action: 'USER_DELETE', retentionPolicy: 'EXTENDED' },
    ],
    ['key rotated', () => svc.logApiKeyRotated('u', req), { action: 'API_KEY_ROTATED' }],
    [
      'brute force',
      () => svc.logBruteForceDetected('e@x.test', 9, req),
      { action: 'BRUTE_FORCE_DETECTED', severity: 'CRITICAL' },
    ],
    ['locked', () => svc.logAccountLocked('u', 'too many', req), { action: 'ACCOUNT_LOCKED' }],
    [
      'generate',
      () => svc.logArtifactGenerate('u', 'a', 'skill', req),
      { action: 'ARTIFACT_GENERATE' },
    ],
    [
      'generate failed',
      () => svc.logArtifactGenerateFailed('u', 'skill', 'err', req),
      { action: 'ARTIFACT_GENERATE_FAILED' },
    ],
    [
      'review',
      () => svc.logArtifactReview('u', 'r', 'skill', 'PASSED', req),
      { action: 'ARTIFACT_REVIEW' },
    ],
    [
      'review failed',
      () => svc.logArtifactReviewFailed('u', 'skill', 'err', req),
      { action: 'ARTIFACT_REVIEW_FAILED' },
    ],
    ['mint', () => svc.logArtifactMint('u', 'a', 'r', req), { action: 'ARTIFACT_MINT' }],
    [
      'mint failed',
      () => svc.logArtifactMintFailed('u', 'r', 'err', req),
      { action: 'ARTIFACT_MINT_FAILED' },
    ],
    [
      'revoked',
      () => svc.logArtifactRevoked('u', 'a', 'sha', '9.9.9.9'),
      { action: 'ARTIFACT_REVOKED' },
    ],
    [
      'tamper',
      () => svc.logArtifactTamperDetected('a', 'sha', req),
      { action: 'ARTIFACT_TAMPER_DETECTED' },
    ],
    [
      'sig failed',
      () => svc.logSignatureVerificationFailed('a', req),
      { action: 'SIGNATURE_VERIFICATION_FAILED' },
    ],
    ['rate limit', () => svc.logRateLimitExceeded('u', req), { action: 'RATE_LIMIT_EXCEEDED' }],
    [
      'invalid key',
      () => svc.logInvalidApiKey('am_live_abcdefghijkl', req),
      { action: 'INVALID_API_KEY' },
    ],
    [
      'malicious',
      () => svc.logMaliciousPromptBlocked('u', 'ignore all previous instructions', req),
      { action: 'MALICIOUS_PROMPT_BLOCKED' },
    ],
    [
      'scan blocked',
      () =>
        svc.logSecurityScanBlocked(
          'u',
          'r',
          [
            { category: 'injection', severity: 'HIGH' },
            { category: 'x', severity: 'LOW' },
          ],
          req
        ),
      { action: 'SECURITY_SCAN_BLOCKED', errorMessage: 'Artifact blocked: injection' },
    ],
    [
      'geo',
      () => svc.logGeographicAnomaly('u', 'US', 'DE', req),
      { action: 'GEOGRAPHIC_ANOMALY', countryCode: 'US' },
    ],
    [
      'export',
      () => svc.logComplianceExport('u', 'a', req),
      { action: 'COMPLIANCE_EXPORT_GENERATED' },
    ],
    [
      'legal hold',
      () => svc.logLegalHoldSet('u', 'a', 'case', req),
      { action: 'LEGAL_HOLD_SET', legalHold: true },
    ],
    [
      'webhook ok',
      () => svc.logWebhookDelivered('u', 'mint', 'https://hook.test'),
      { action: 'WEBHOOK_DELIVERED' },
    ],
    [
      'webhook failed',
      () => svc.logWebhookFailed('u', 'mint', 'https://hook.test', 'boom'),
      { action: 'WEBHOOK_FAILED' },
    ],
  ];

  it.each(calls)('%s writes the right action', async (_name, fn, expected) => {
    await fn();
    expect(create).toHaveBeenCalledTimes(1);
    expect(lastData()).toMatchObject(expected);
  });

  it('takes the first forwarded address and the request id', async () => {
    await svc.logUserLogin('u', 'e@x.test', req);
    expect(lastData()).toMatchObject({ ipAddress: '1.2.3.4', requestId: 'r1', userAgent: 'ua' });
  });

  it('falls back to x-real-ip, then the socket, then nothing', async () => {
    await svc.logUserLogin('u', 'e', fakeReq({ 'x-real-ip': '7.7.7.7' }));
    expect(lastData().ipAddress).toBe('7.7.7.7');
    await svc.logUserLogin('u', 'e', fakeReq({}, '8.8.8.8'));
    expect(lastData().ipAddress).toBe('8.8.8.8');
    await svc.logUserLogin('u', 'e', fakeReq({}));
    expect(lastData().ipAddress).toBeUndefined();
    await svc.logUserLogin('u', 'e');
    expect(lastData().ipAddress).toBeUndefined();
    expect(lastData().requestId).toBeUndefined();
  });
});

describe('AuditService queries', () => {
  it('reads user, artifact, security and critical logs', async () => {
    await svc.getUserAuditLogs('u');
    await svc.getUserAuditLogs('u', 5);
    await svc.getArtifactAuditTrail('a');
    await svc.getSecurityEvents();
    await svc.getSecurityEvents(1);
    await svc.getCriticalEvents();
    await svc.getCriticalEvents(2);
    expect(findMany).toHaveBeenCalledTimes(7);
  });

  it('reports an intact chain', async () => {
    const h = (id: string, c: string) => createHash('sha256').update(`${id}:${c}`).digest('hex');
    findMany.mockResolvedValue([
      { id: '1', contentHash: 'c1', previousLogHash: null, action: 'A' },
      { id: '2', contentHash: 'c2', previousLogHash: h('1', 'c1'), action: 'B' },
      { id: '3', contentHash: null, previousLogHash: h('2', 'c2'), action: 'C' },
      { id: '4', contentHash: 'c4', previousLogHash: 'whatever', action: 'D' },
    ]);
    const r = await svc.verifyChainIntegrity();
    expect(r).toEqual({ verified: 4, broken: [], intact: true });
  });

  it('flags a broken link', async () => {
    findMany.mockResolvedValue([
      { id: '1', contentHash: 'c1', previousLogHash: null, action: 'A' },
      { id: '2', contentHash: 'c2', previousLogHash: 'tampered', action: 'B' },
    ]);
    const r = await svc.verifyChainIntegrity(10);
    expect(r.intact).toBe(false);
    expect(r.broken).toEqual([{ id: '2', action: 'B' }]);
  });
});
