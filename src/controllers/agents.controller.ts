import { Request, Response, NextFunction } from 'express';
import { timingSafeEqual } from 'crypto';
import { agentService } from '../services/agent.service';
import { auditService } from '../services/audit.service';
import { gateLog, describeTarget } from '../services/gateLog.service';
import { AuthenticatedRequest, ErrorCode } from '../types';
import { AppError } from '../middleware/errorHandler';
import { AgentRequest } from '../middleware/agentSignature';
import { DIRECTORY_MEDIA_TYPE } from '../utils/agentSignature';

function isAdmin(req: Request): boolean {
  const provided = Buffer.from((req.headers['x-admin-secret'] as string) ?? '');
  const expected = Buffer.from(process.env.ADMIN_SECRET ?? '');
  return (
    expected.length > 0 &&
    provided.length === expected.length &&
    timingSafeEqual(provided, expected)
  );
}

export class AgentsController {
  /** POST /api/agents — register an agent (API key) */
  async register(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const agent = await agentService.register(req.user!.id, req.body ?? {});
      await auditService.logAgentRegistered(req.user!.id, agent.id, agent.sealHash, req);
      res.status(201).json({ success: true, data: agent });
    } catch (err) {
      next(err);
    }
  }

  /** GET /api/agents — the caller's agents (API key) */
  async list(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      res.json({ success: true, data: await agentService.list(req.user!.id) });
    } catch (err) {
      next(err);
    }
  }

  /** GET /api/agents/:id — public agent record (no email, no account id) */
  async get(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const agent = await agentService.get(req.params.id);
      if (!agent) throw new AppError(404, 'Agent not found', ErrorCode.NOT_FOUND);
      res.json({ success: true, data: agent });
    } catch (err) {
      next(err);
    }
  }

  /** GET /api/agents/:id/directory — the agent's key directory (JWKS) */
  async directory(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const jwks = await agentService.directory(req.params.id);
      if (!jwks) {
        res.status(404).json({
          success: false,
          error: { message: 'No active agent with this ID', code: ErrorCode.NOT_FOUND },
        });
        return;
      }
      res.setHeader('Cache-Control', 'max-age=60');
      res.type(DIRECTORY_MEDIA_TYPE).send(JSON.stringify(jwks));
    } catch (err) {
      next(err);
    }
  }

  /** POST /api/agents/:id/domain — show a domain the owner proved by DNS (API key) */
  async verifyDomain(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const agent = await agentService.verifyDomain(req.user!.id, req.params.id, req.body ?? {});
      res.json({ success: true, data: agent });
    } catch (err) {
      next(err);
    }
  }

  /** DELETE /api/agents/:id/domain (API key) */
  async removeDomain(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const agent = await agentService.removeDomain(req.user!.id, req.params.id);
      res.json({ success: true, data: agent });
    } catch (err) {
      next(err);
    }
  }

  /** PUT /api/agents/:id/seal — change the sealed files (API key + agent key proof) */
  async reseal(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const agent = await agentService.reseal(req.user!.id, req.params.id, req.body ?? {});
      await auditService.logAgentResealed(req.user!.id, agent.id, agent.sealHash, req);
      res.json({ success: true, data: agent });
    } catch (err) {
      next(err);
    }
  }

  /** POST /api/agents/:id/revoke — owner's API key or X-Admin-Secret */
  async revoke(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const asAdmin = isAdmin(req);
      if (!asAdmin && !req.user) {
        throw new AppError(401, 'API key or admin secret required', ErrorCode.UNAUTHORIZED);
      }
      const { agent, ownerId } = await agentService.revoke(
        req.params.id,
        { userId: req.user?.id, asAdmin },
        req.body?.reason
      );
      await auditService.logAgentRevoked(ownerId, agent.id, asAdmin ? 'ADMIN' : 'OWNER', req);
      res.json({ success: true, data: agent });
    } catch (err) {
      next(err);
    }
  }

  /** POST /api/agents/:id/keys — switch to a new key (API key + new key proof) */
  async rotateKey(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const agent = await agentService.rotateKey(req.user!.id, req.params.id, req.body ?? {});
      await auditService.logAgentKeyRotated(req.user!.id, agent.id, agent.keyid, req);
      res.status(201).json({ success: true, data: agent });
    } catch (err) {
      next(err);
    }
  }

  /** POST /api/agents/:id/keys/:keyid/revoke — stop an old key at once (owner or admin) */
  async revokeKey(req: AuthenticatedRequest, res: Response, next: NextFunction): Promise<void> {
    try {
      const asAdmin = isAdmin(req);
      if (!asAdmin && !req.user) {
        throw new AppError(401, 'API key or admin secret required', ErrorCode.UNAUTHORIZED);
      }
      const { agent, ownerId } = await agentService.revokeKey(
        req.params.id,
        req.params.keyid,
        { userId: req.user?.id, asAdmin },
        req.body?.reason
      );
      await auditService.logAgentKeyRevoked(
        ownerId,
        agent.id,
        req.params.keyid,
        asAdmin ? 'ADMIN' : 'OWNER',
        req
      );
      res.json({ success: true, data: agent });
    } catch (err) {
      next(err);
    }
  }

  /** GET /api/agents/revoked — revoked agents and keys, for verifiers that pin agents */
  async revoked(_req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      res.setHeader('Cache-Control', 'max-age=30');
      res.json({ success: true, data: await agentService.revocations() });
    } catch (err) {
      next(err);
    }
  }

  /**
   * POST /api/agents/verify — check a signed request on behalf of another
   * service. Body: { method, url, headers, body?, expectedAuthority } — the request as it
   * was received, plus your own host(s).
   */
  async verify(req: Request, res: Response, next: NextFunction): Promise<void> {
    try {
      const { method, url, headers, body, expectedAuthority } = req.body ?? {};
      if (
        typeof method !== 'string' ||
        typeof url !== 'string' ||
        typeof headers !== 'object' ||
        headers === null
      ) {
        throw new AppError(400, 'method, url and headers are required', ErrorCode.VALIDATION_ERROR);
      }
      if (body !== undefined && typeof body !== 'string') {
        throw new AppError(
          400,
          'body must be the raw request body as a string',
          ErrorCode.VALIDATION_ERROR
        );
      }
      const hosts: unknown[] = ([] as unknown[]).concat(expectedAuthority ?? []);
      if (!hosts.length || !hosts.every((h) => typeof h === 'string' && h)) {
        throw new AppError(
          400,
          'expectedAuthority (your own host) is required',
          ErrorCode.VALIDATION_ERROR
        );
      }
      const result = await agentService.verifyRequest(
        { method, url, headers, body },
        { expectedAuthority: hosts as string[] }
      );
      // Only requests that name a registered agent are worth keeping: anyone can
      // post junk here
      if (result.agent) {
        await gateLog.record({
          source: 'VERIFY',
          outcome: result.valid ? 'PASSED' : 'REFUSED',
          reason: 'agent-signature',
          detail: result.error ?? 'Valid agent signature',
          agentId: result.agent.id,
          method,
          path: describeTarget(url),
        });
      }
      res.status(result.valid ? 200 : 401).json({ success: result.valid, data: result });
    } catch (err) {
      next(err);
    }
  }

  /** GET /api/agents/whoami — echo the calling agent (requires an agent signature) */
  whoami(req: AgentRequest, res: Response): void {
    res.json({ success: true, data: req.agent });
  }
}

export const agentsController = new AgentsController();
