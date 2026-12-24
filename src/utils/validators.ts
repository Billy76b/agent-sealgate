import { z } from 'zod';

// Authentication schemas
export const registerSchema = z.object({
  email: z.string().email('Invalid email address'),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters')
    .regex(/[A-Z]/, 'Password must contain at least one uppercase letter')
    .regex(/[a-z]/, 'Password must contain at least one lowercase letter')
    .regex(/[0-9]/, 'Password must contain at least one number'),
});

export const loginSchema = z.object({
  email: z.string().email('Invalid email address'),
  password: z.string().min(1, 'Password is required'),
});

// All supported artifact types across all platforms
const ARTIFACT_TYPES = [
  'SLASH_COMMAND',
  'SUB_AGENT',
  'MCP_SERVER',
  'SKILL',
  'GPT_INSTRUCTIONS',
  'GPT_ACTION',
  'GEMINI_EXTENSION',
  'GEMINI_PROMPT',
] as const;

// Generation schemas
export const generateSchema = z.object({
  type: z.enum(ARTIFACT_TYPES, {
    error: () => `Invalid artifact type. Choose: ${ARTIFACT_TYPES.join(', ')}`,
  }),
  prompt: z
    .string()
    .min(10, 'Prompt must be at least 10 characters')
    .max(5000, 'Prompt must not exceed 5000 characters'),
  provider: z
    .enum(['anthropic', 'openai', 'google', 'mistral'], {
      error: () => 'Invalid provider. Choose: anthropic, openai, google, mistral',
    })
    .optional()
    .default('anthropic'),
});

// Review schema — for externally sourced artifacts
export const reviewSchema = z.object({
  type: z.enum(ARTIFACT_TYPES, {
    error: () => `Invalid artifact type. Choose: ${ARTIFACT_TYPES.join(', ')}`,
  }),
  platform: z.enum(['CLAUDE_CODE', 'CHATGPT', 'GEMINI'], {
    error: () => 'Invalid platform. Choose: CLAUDE_CODE, CHATGPT, GEMINI',
  }),
  code: z
    .string()
    .min(10, 'Artifact code must be at least 10 characters')
    .max(50000, 'Artifact code must not exceed 50 000 characters'),
});

// Mint schema — signs a reviewed artifact
export const mintSchema = z.object({
  reviewId: z.string().min(1, 'reviewId is required'),
  label: z.string().max(200).optional(),
});

// Password reset schemas
export const forgotPasswordSchema = z.object({
  email: z.string().email('Invalid email address'),
});

export const resetPasswordSchema = z.object({
  token: z.string().min(1, 'Token is required'),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters')
    .regex(/[A-Z]/, 'Password must contain at least one uppercase letter')
    .regex(/[a-z]/, 'Password must contain at least one lowercase letter')
    .regex(/[0-9]/, 'Password must contain at least one number'),
});

// Export types
export type RegisterInput = z.infer<typeof registerSchema>;
export type LoginInput = z.infer<typeof loginSchema>;
export type GenerateInput = z.infer<typeof generateSchema>;
export type ReviewInput = z.infer<typeof reviewSchema>;
export type MintInput = z.infer<typeof mintSchema>;

// Dashboard queries
export const dashboardGateQuery = z.object({
  range: z.enum(['24h', '7d', '30d']).default('7d'),
  outcome: z.enum(['passed', 'refused']).optional(),
  after: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .optional(),
});

export const dashboardAuditQuery = z.object({
  after: z
    .string()
    .regex(/^[a-z0-9]{8,40}$/)
    .optional(),
});
