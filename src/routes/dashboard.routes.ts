import express, { Router } from 'express';
import path from 'path';
import { dashboardController as c } from '../controllers/dashboard.controller';
import { confirmPassword, requireSession, sameOriginOnly } from '../middleware/dashboardGuard';
import { ipRateLimit } from '../middleware/rateLimit';

/**
 * The dashboard: static pages at /dashboard and their API at /api/dashboard.
 *
 * The pages live in dashboard/, not public/, because hosts such as Vercel serve
 * public/ themselves, without this server's security headers.
 */
export const isDashboardPath = (p: string): boolean =>
  /^\/(api\/)?dashboard(\/|$)/.test(p.toLowerCase());

const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "form-action 'self'",
  "base-uri 'none'",
  "frame-ancestors 'none'",
  // The browser refuses to turn text into HTML, whatever a script does
  "require-trusted-types-for 'script'",
  "trusted-types 'none'",
].join('; ');

export const dashboardPages = Router();
dashboardPages.use((_req, res, next) => {
  res.setHeader('Content-Security-Policy', CSP);
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('X-Robots-Tag', 'noindex');
  next();
});
dashboardPages.use(
  express.static(path.join(__dirname, '../../dashboard'), {
    setHeaders: (res) => res.setHeader('Cache-Control', 'no-cache'),
  })
);

const router = Router();
router.use(sameOriginOnly);

router.post('/session', ipRateLimit('auth'), c.signIn);
router.delete('/session', c.signOut);

router.use(requireSession);
router.get('/session', c.session);
router.delete('/sessions', c.signOutEverywhere);
router.get('/agents', c.agents);
router.get('/gate', c.gate);
router.get('/activity', c.activity);
router.get('/sites', c.sites);
router.post('/sites', confirmPassword, c.addSite);
router.delete('/sites/:id', confirmPassword, c.removeSite);
router.post('/agents/:id/revoke', confirmPassword, c.revokeAgent);
router.post('/agents/:id/keys', confirmPassword, c.rotateAgentKey);
router.post('/agents/:id/keys/:keyid/revoke', confirmPassword, c.revokeAgentKey);
router.post('/api-key', confirmPassword, c.replaceApiKey);

export default router;
