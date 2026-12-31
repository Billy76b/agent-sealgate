import { NextFunction, Response } from 'express';
import { agentService } from '../services/agent.service';
import { auditService } from '../services/audit.service';
import { authService } from '../services/auth.service';
import { dashboardService, isOperator } from '../services/dashboard.service';
import { dashboardSessions } from '../services/dashboardSession.service';
import { jwtService } from '../services/jwt.service';
import { siteService } from '../services/site.service';
import { userService } from '../services/user.service';
import { DashboardRequest } from '../middleware/dashboardGuard';
import { dashboardAuditQuery, dashboardGateQuery, loginSchema } from '../utils/validators';

type Handler = (req: DashboardRequest, res: Response) => Promise<void>;

/** Send what a handler throws to the error handler. */
const handle =
  (fn: Handler) =>
  (req: DashboardRequest, res: Response, next: NextFunction): void => {
    fn(req, res).catch(next);
  };

const account = (user: NonNullable<DashboardRequest['user']>, expiresAt?: Date) => ({
  user: {
    id: user.id,
    email: user.email,
    apiKeyPrefix: user.apiKeyPrefix,
    createdAt: user.createdAt.toISOString(),
  },
  operator: isOperator(user.id),
  expiresAt: expiresAt?.toISOString(),
});

export const dashboardController = {
  /** POST /session — sign in. The token goes in the cookie, never in the reply. */
  signIn: handle(async (req, res) => {
    const { email, password } = loginSchema.parse(req.body);
    let user;
    try {
      user = await authService.login(email, password);
    } catch (err) {
      await auditService.logLoginFailed(email, (err as Error).message, req);
      throw err;
    }
    const expiresAt = await dashboardSessions.start(user.id, req, res);
    await auditService.logUserLogin(user.id, user.email, req);
    res.json({ success: true, data: account(user, expiresAt) });
  }),

  /** GET /session — who is signed in */
  session: handle(async (req, res) => {
    res.json({ success: true, data: account(req.user!, req.sessionExpiresAt) });
  }),

  /** DELETE /session — sign out this browser */
  signOut: handle(async (req, res) => {
    const session = await dashboardSessions.find(req);
    await dashboardSessions.end(req, res);
    if (session) await auditService.logUserLogout(session.user.id, req);
    res.json({ success: true });
  }),

  /** DELETE /sessions — sign out everywhere, API sign-ins included */
  signOutEverywhere: handle(async (req, res) => {
    await jwtService.revokeAllUserTokens(req.user!.id);
    await dashboardSessions.end(req, res);
    await auditService.logUserLogout(req.user!.id, req);
    res.json({ success: true });
  }),

  /** GET /agents */
  agents: handle(async (req, res) => {
    res.json({ success: true, data: await dashboardService.agents(req.user!.id) });
  }),

  /** GET /gate?range=24h|7d|30d&outcome=passed|refused&after=<id> */
  gate: handle(async (req, res) => {
    const query = dashboardGateQuery.parse(req.query);
    res.json({ success: true, data: await dashboardService.gate(req.user!.id, query) });
  }),

  /** GET /activity?after=<id> */
  activity: handle(async (req, res) => {
    const { after } = dashboardAuditQuery.parse(req.query);
    res.json({ success: true, data: await dashboardService.activity(req.user!, after) });
  }),

  /** GET /sites — sites running the gate, and what they saw */
  sites: handle(async (req, res) => {
    res.json({ success: true, data: await siteService.list(req.user!.id) });
  }),

  /** POST /sites — a new report key, shown once (password again) */
  addSite: handle(async (req, res) => {
    const site = await siteService.create(req.user!.id, req.body?.name);
    res.status(201).json({ success: true, data: site });
  }),

  /** DELETE /sites/:id — the site, its key and its history (password again) */
  removeSite: handle(async (req, res) => {
    await siteService.remove(req.user!.id, req.params.id);
    res.json({ success: true });
  }),

  /** POST /agents/:id/revoke — for good (password again) */
  revokeAgent: handle(async (req, res) => {
    const userId = req.user!.id;
    const { agent } = await agentService.revoke(req.params.id, { userId }, req.body?.reason);
    await auditService.logAgentRevoked(userId, agent.id, 'OWNER', req);
    res.json({ success: true, data: { id: agent.id, status: agent.status } });
  }),

  /** POST /agents/:id/keys — switch to a key the browser made (password again) */
  rotateAgentKey: handle(async (req, res) => {
    const userId = req.user!.id;
    const agent = await agentService.rotateKey(userId, req.params.id, req.body ?? {});
    await auditService.logAgentKeyRotated(userId, agent.id, agent.keyid, req);
    res.status(201).json({ success: true, data: { id: agent.id, keyid: agent.keyid } });
  }),

  /** POST /agents/:id/keys/:keyid/revoke — stop an old key now (password again) */
  revokeAgentKey: handle(async (req, res) => {
    const userId = req.user!.id;
    const { id, keyid } = req.params;
    const { agent } = await agentService.revokeKey(id, keyid, { userId }, req.body?.reason);
    await auditService.logAgentKeyRevoked(userId, agent.id, keyid, 'OWNER', req);
    res.json({ success: true, data: { id: agent.id, keyid } });
  }),

  /** POST /api-key — replace the account's API key; the new one is shown once (password again) */
  replaceApiKey: handle(async (req, res) => {
    const { apiKey, apiKeyPrefix } = await userService.rotateApiKey(req.user!.id);
    await auditService.logApiKeyRotated(req.user!.id, req);
    res.json({ success: true, data: { apiKey, apiKeyPrefix } });
  }),
};
