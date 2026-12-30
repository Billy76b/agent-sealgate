import {
  OpenApiGeneratorV3,
  OpenAPIRegistry,
  extendZodWithOpenApi,
} from '@asteasolutions/zod-to-openapi';
import { z } from 'zod';

extendZodWithOpenApi(z);

const registry = new OpenAPIRegistry();

// ─── Reusable schemas ─────────────────────────────────────────────────────────

const ArtifactTypeSchema = z
  .enum([
    'SLASH_COMMAND',
    'SUB_AGENT',
    'MCP_SERVER',
    'SKILL',
    'GPT_INSTRUCTIONS',
    'GPT_ACTION',
    'GEMINI_EXTENSION',
    'GEMINI_PROMPT',
    'INSTRUCTIONS',
    'RULE',
    'OTHER',
  ])
  .openapi({ description: 'Type of AI artifact to generate or review' });

const PlatformSchema = z
  .enum(['CLAUDE_CODE', 'CHATGPT', 'GEMINI', 'CURSOR', 'COPILOT', 'CODEX', 'ANY'])
  .openapi({ description: 'Target AI platform' });

const ReviewFindingSchema = z
  .object({
    severity: z.enum(['HIGH', 'MEDIUM', 'LOW', 'INFO']).openapi({ example: 'LOW' }),
    category: z.string().openapi({ example: 'MISSING_PROVENANCE' }),
    description: z.string().openapi({ example: 'Artifact lacks _provenance field' }),
    location: z.string().optional().openapi({ example: '_provenance' }),
  })
  .openapi('ReviewFinding');

const ArtifactResponseSchema = z
  .object({
    id: z.string().optional().openapi({ example: 'clx_artifact_xyz' }),
    type: ArtifactTypeSchema,
    platform: PlatformSchema,
    operation: z.enum(['generate', 'mint']),
    code: z.string().optional().openapi({ description: 'Generated or minted artifact JSON' }),
    signature: z.string().openapi({ example: 'zT4e...qA==' }),
    publicKey: z.string().openapi({ example: 'base64_public_key' }),
    timestamp: z.string().openapi({ example: '2026-03-22T12:00:00.000Z' }),
  })
  .openapi('ArtifactResponse');

const ErrorResponseSchema = z
  .object({
    success: z.literal(false),
    error: z.object({
      message: z.string(),
      code: z.string().optional(),
    }),
  })
  .openapi('ErrorResponse');

// ─── Security scheme ──────────────────────────────────────────────────────────

registry.registerComponent('securitySchemes', 'ApiKeyAuth', {
  type: 'apiKey',
  in: 'header',
  name: 'X-API-Key',
  description:
    'Your Agent Sealgate API key (format: `sg_<43 random characters>`; shown once when issued, stored only as a hash)',
});

// ─── POST /api/generate ───────────────────────────────────────────────────────

registry.registerPath({
  method: 'post',
  path: '/api/generate',
  summary: 'Generate a signed artifact from a prompt',
  description:
    'Generates a production-ready AI artifact using the chosen LLM provider. The artifact is validated as JSON, signed with Ed25519, stored, and returned with full signature metadata. Counts as 1 operation against your daily quota.',
  tags: ['Artifacts'],
  security: [{ ApiKeyAuth: [] }],
  request: {
    body: {
      content: {
        'application/json': {
          schema: z.object({
            type: ArtifactTypeSchema,
            prompt: z
              .string()
              .min(10)
              .max(5000)
              .openapi({ example: 'Create a GPT Action that queries a Postgres database' }),
            provider: z
              .enum(['anthropic', 'openai', 'google', 'mistral'])
              .optional()
              .openapi({ example: 'anthropic', description: 'LLM provider (default: anthropic)' }),
          }),
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Artifact generated and signed successfully',
      content: {
        'application/json': {
          schema: z.object({
            success: z.literal(true),
            data: z.object({
              artifact: ArtifactResponseSchema,
              aiDisclosure: z.object({
                ai_generated: z.literal(true),
                generated_by: z.literal('Agent Sealgate'),
                provider: z.string(),
                model: z.string(),
              }),
            }),
          }),
        },
      },
    },
    400: {
      description: 'Validation error',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    401: {
      description: 'Invalid or missing API key',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    429: {
      description: 'Daily quota exceeded',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
  },
});

// ─── POST /api/review ─────────────────────────────────────────────────────────

registry.registerPath({
  method: 'post',
  path: '/api/review',
  summary: 'Security-scan an external artifact',
  description:
    'Submits an externally sourced artifact for static security analysis. No LLM is used — scanning is deterministic and sub-10ms. Returns a risk score (0–100), categorized findings, and a `reviewId` to pass to `/api/mint` if the artifact passes. Counts as 1 operation against your daily quota.',
  tags: ['Artifacts'],
  security: [{ ApiKeyAuth: [] }],
  request: {
    body: {
      content: {
        'application/json': {
          schema: z.object({
            type: ArtifactTypeSchema,
            platform: PlatformSchema,
            format: z.enum(['JSON', 'MARKDOWN', 'TEXT']).default('JSON'),
            code: z.string().min(1).max(200000).openapi({
              description: 'JSON: 10 to 50,000 characters. MARKDOWN and TEXT: up to 200,000',
              example: '{"name":"deploy","description":"Deploy to prod","prompt":"Run deploy"}',
            }),
          }),
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Review completed — check `status` field for result',
      content: {
        'application/json': {
          schema: z.object({
            success: z.literal(true),
            data: z.object({
              reviewId: z.string().openapi({ example: 'clx_abc123' }),
              status: z.enum(['PASSED', 'WARNING', 'FAILED']),
              riskScore: z.number().min(0).max(100).openapi({ example: 8 }),
              findings: z.array(ReviewFindingSchema),
              summary: z.string().openapi({
                example: 'Risk score: 8/100. 1 low-severity finding. Artifact passed review.',
              }),
            }),
          }),
        },
      },
    },
    400: {
      description: 'Validation error',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    401: {
      description: 'Invalid or missing API key',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    429: {
      description: 'Daily quota exceeded',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
  },
});

// ─── POST /api/mint ───────────────────────────────────────────────────────────

registry.registerPath({
  method: 'post',
  path: '/api/mint',
  summary: 'Cryptographically sign a reviewed artifact',
  description:
    'Signs an artifact that passed Review with Ed25519. The `reviewId` is single-use — once minted the review record is consumed. Any edit after minting breaks the signature. Blocked if Review returned `FAILED` (risk score ≥ 60). Counts as 1 operation against your daily quota.',
  tags: ['Artifacts'],
  security: [{ ApiKeyAuth: [] }],
  request: {
    body: {
      content: {
        'application/json': {
          schema: z.object({
            reviewId: z.string().openapi({ example: 'clx_abc123' }),
            path: z
              .string()
              .optional()
              .openapi({ description: 'Repo path, required for MARKDOWN and TEXT' }),
            acceptFindings: z
              .array(z.string())
              .optional()
              .openapi({ description: 'MEDIUM warning categories you accept' }),
            label: z
              .string()
              .max(200)
              .optional()
              .openapi({ example: 'Approved by security team 2026-03-22' }),
          }),
        },
      },
    },
  },
  responses: {
    200: {
      description: 'Artifact minted and signed successfully',
      content: {
        'application/json': {
          schema: z.object({
            success: z.literal(true),
            data: z.object({
              artifact: ArtifactResponseSchema,
              reviewId: z.string(),
              mintDisclosure: z.object({
                ai_generated: z.literal(false),
                verified_by: z.literal('Agent Sealgate'),
                review_status: z.enum(['PASSED', 'WARNING']),
              }),
            }),
          }),
        },
      },
    },
    400: {
      description: 'Validation error',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    401: {
      description: 'Invalid or missing API key',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    404: {
      description: 'Review record not found',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    409: {
      description: 'Review already minted',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    422: {
      description: 'Artifact failed review — minting blocked',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
    429: {
      description: 'Daily quota exceeded',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
  },
});

// ─── GET /api/usage ───────────────────────────────────────────────────────────

registry.registerPath({
  method: 'get',
  path: '/api/usage',
  summary: 'Get current daily usage and quota',
  description:
    'Returns your operation count for today and remaining quota. Generate, Review, and Mint each consume 1 unit.',
  tags: ['Account'],
  security: [{ ApiKeyAuth: [] }],
  responses: {
    200: {
      description: 'Usage data',
      content: {
        'application/json': {
          schema: z.object({
            success: z.literal(true),
            data: z.object({
              dailyLimit: z
                .number()
                .nullable()
                .openapi({ example: 100, description: 'null when the daily limit is off' }),
              usedToday: z.number().openapi({ example: 4 }),
              remainingToday: z.number().nullable().openapi({ example: 96 }),
              totalTokensUsed: z.number().openapi({ example: 6200 }),
            }),
          }),
        },
      },
    },
    401: {
      description: 'Invalid or missing API key',
      content: { 'application/json': { schema: ErrorResponseSchema } },
    },
  },
});

// ─── Generator ────────────────────────────────────────────────────────────────

export function buildOpenApiDocument() {
  const generator = new OpenApiGeneratorV3(registry.definitions);

  return generator.generateDocument({
    openapi: '3.0.0',
    info: {
      title: 'Agent Sealgate API',
      version: '1.0.0',
      description:
        'The verified AI artifact infrastructure. Generate, Review, and Mint signed artifacts across Claude Code, ChatGPT, and Google Gemini.\n\n' +
        '**Authentication:** Pass your API key in the `X-API-Key` header.\n\n' +
        '**Quota:** Each Generate, Review, and Mint operation counts as 1 unit toward the daily limit set by `DAILY_OPERATION_LIMIT`.\n\n' +
        '**Signatures:** Every artifact response includes an `Ed25519` `signature` and `publicKey` for client-side tamper verification.',
      license: {
        name: 'Apache-2.0',
        url: 'https://www.apache.org/licenses/LICENSE-2.0',
      },
    },
    servers: [
      {
        url: 'http://localhost:3000',
        description: 'Local development',
      },
    ],
  });
}
