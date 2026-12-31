import express, { Application } from 'express';
import helmet from 'helmet';
import path from 'path';
import cookieParser from 'cookie-parser';
import { corsMiddleware } from './middleware/cors';
import { errorHandler } from './middleware/errorHandler';
import { validateRequest, enforceHttps } from './middleware/validateRequest';
import { auditLogger } from './middleware/auditLogger';
import { requestLogger } from './middleware/requestLogger';
import authRoutes from './routes/auth.routes';
import generateRoutes from './routes/generate.routes';
import usageRoutes from './routes/usage.routes';
import healthRoutes from './routes/health.routes';
import reviewRoutes from './routes/review.routes';
import mintRoutes from './routes/mint.routes';
import docsRoutes from './routes/docs.routes';
import verifyRoutes from './routes/verify.routes';
import artifactsRoutes from './routes/artifacts.routes';
import studioRoutes from './routes/studio.routes';
import reviewsRoutes from './routes/reviews.routes';
import agentsRoutes from './routes/agents.routes';
import keysRoutes from './routes/keys.routes';
import sitesRoutes from './routes/sites.routes';
import dashboardRoutes, { dashboardPages, isDashboardPath } from './routes/dashboard.routes';
import { botGate } from './middleware/botGate';
import { parseTrustProxy, proxyGuard } from './config/deploymentCheck';
import { authService } from './services/auth.service';

const app: Application = express();

// Behind a reverse proxy, set TRUST_PROXY to the proxy address or subnet
// (e.g. loopback or 10.0.0.0/8) so req.ip is the client's address. The bot
// gate and per-address rate limits rely on it. proxyGuard warns once when
// live traffic shows the setting doesn't match how requests arrive.
const trustProxy = parseTrustProxy(process.env.TRUST_PROXY);
if (trustProxy !== undefined) app.set('trust proxy', trustProxy);
app.use(proxyGuard(trustProxy));

// Security middleware — strict same-origin Content Security Policy
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        frameSrc: ["'none'"],
        connectSrc: ["'self'"],
        imgSrc: ["'self'", 'data:'],
        styleSrc: ["'self'", "'unsafe-inline'"],
      },
    },
  })
);
app.use(enforceHttps);

// CORS. The dashboard is left out: only its own pages may call it, so it never
// gets the headers that let another site read its replies.
app.use((req, res, next) => (isDashboardPath(req.path) ? next() : corsMiddleware(req, res, next)));

// Body parsing
// Keep the raw body so signed agent requests can be checked against Content-Digest
app.use(
  express.json({
    limit: '1mb',
    verify: (req, _res, buf) => {
      (req as unknown as { rawBody?: Buffer }).rawBody = buf;
    },
  })
);
app.use(express.urlencoded({ extended: true, limit: '1mb' }));

// Cookie parsing
app.use(cookieParser());

// Request validation and sanitization
app.use(validateRequest);

// Request logging (development)
if (process.env.NODE_ENV !== 'production') {
  app.use(requestLogger);
}

// Audit logging
app.use(auditLogger);

// Bot gate (BOT_GATE_MODE, strict by default): unverified bots are refused.
// Endpoints built for scripts and verifiers stay open, and a valid API key
// is accountable on its own, so those skip the gate.
// Badges are fetched by image proxies (GitHub's camo, for example), and the
// revocation check by the CLI and verify library.
const SCRIPT_PATHS = [
  '/health',
  '/api/verify',
  '/api/agents',
  '/api/docs',
  '/api/studio/verify',
  '/api/studio/badge',
  '/api/studio/revoked',
  '/api/studio/revoke',
  '/api/sites/report',
];
app.use(
  botGate({
    skip: async (req) => {
      if (SCRIPT_PATHS.some((p) => req.path === p || req.path.startsWith(`${p}/`))) return true;
      const apiKey = req.headers['x-api-key'];
      if (typeof apiKey !== 'string' || apiKey === '') return false;
      return authService.validateApiKey(apiKey).then(
        () => true,
        () => false
      );
    },
  })
);

// Static frontend
app.use(express.static(path.join(__dirname, '../public')));
app.use('/dashboard', dashboardPages);

// Health check routes
app.use('/health', healthRoutes);

// API routes
app.use('/api/auth', authRoutes);
app.use('/api/generate', generateRoutes);
app.use('/api/usage', usageRoutes);
app.use('/api/review', reviewRoutes);
app.use('/api/sites', sitesRoutes);
app.use('/api/mint', mintRoutes);
app.use('/api/docs', docsRoutes);
app.use('/api/verify', verifyRoutes);
app.use('/api/artifacts', artifactsRoutes);
app.use('/api/studio', studioRoutes);
app.use('/api/reviews', reviewsRoutes);
app.use('/api/agents', agentsRoutes);
app.use('/api/keys', keysRoutes);
app.use('/api/dashboard', dashboardRoutes);

// 404 handler
app.use((_req, res) => {
  res.status(404).json({
    success: false,
    error: {
      message: 'Route not found',
      code: 'NOT_FOUND',
    },
  });
});

// Global error handler (must be last)
app.use(errorHandler);

export default app;
