import { Router, Request, Response } from 'express';
import swaggerUi from 'swagger-ui-express';
import { buildOpenApiDocument } from '../config/openapi';

const router = Router();

// Build once at startup — not per-request
const spec = buildOpenApiDocument();

// Serve the raw OpenAPI JSON at /api/docs/openapi.json
router.get('/openapi.json', (_req: Request, res: Response) => {
  res.setHeader('Content-Type', 'application/json');
  res.send(spec);
});

// Serve Swagger UI at /api/docs
router.use(
  '/',
  swaggerUi.serve,
  swaggerUi.setup(spec, {
    customSiteTitle: 'Agent Sealgate API Docs',
    customCss: `
      .swagger-ui .topbar { background: #0a0a0c; border-bottom: 1px solid rgba(255,255,255,0.08); }
      .swagger-ui .topbar-wrapper img { display: none; }
      .swagger-ui .topbar-wrapper::before { content: 'Agent Sealgate API'; color: #a78bfa; font-weight: 700; font-size: 1.2rem; }
      .swagger-ui .info .title { color: #e5e7eb; }
      body { background: #0a0a0c; }
    `,
    swaggerOptions: {
      persistAuthorization: true,
      displayRequestDuration: true,
      tryItOutEnabled: true,
    },
  })
);

export default router;
