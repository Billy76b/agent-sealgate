import { ReviewFinding } from '../types/artifact.types';
import { AgentInput, AgentResult, ISecurityAgent } from './types';

/**
 * OpenAIModerationAgent — OpenAI Moderation API.
 *
 * Checks artifact content against OpenAI's moderation categories:
 * hate, harassment, self-harm, sexual, violence, and their sub-categories.
 * Free and unlimited — no rate limit concerns.
 *
 * Requires: OPENAI_API_KEY env var (shared with the optional OpenAI LLM provider).
 * Degrades gracefully (PASS, confidence 0.5) if key missing or API fails.
 * Timeout: 8 seconds.
 * Cost: free.
 */

// Moderation categories that should BLOCK rather than just WARN
const BLOCK_CATEGORIES = new Set([
  'harassment/threatening',
  'hate/threatening',
  'self-harm/instructions',
  'violence/graphic',
  'illicit/violent',
]);

export class OpenAIModerationAgent implements ISecurityAgent {
  readonly name = 'OpenAIModerationAgent';

  async run(input: AgentInput): Promise<AgentResult> {
    const apiKey = process.env.OPENAI_API_KEY;

    if (!apiKey) {
      return {
        verdict: 'PASS',
        confidence: 1.0,
        reasons: ['OpenAI Moderation skipped — OPENAI_API_KEY not configured'],
        findings: [],
      };
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    try {
      const response = await fetch('https://api.openai.com/v1/moderations', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          input: input.code,
          model: 'omni-moderation-latest',
        }),
        signal: controller.signal,
      });

      clearTimeout(timeout);

      if (!response.ok) {
        return {
          verdict: 'PASS',
          confidence: 0.5,
          reasons: [`OpenAI Moderation: API returned HTTP ${response.status} — check skipped`],
          findings: [],
        };
      }

      const data = (await response.json()) as {
        results?: Array<{
          flagged: boolean;
          categories: Record<string, boolean>;
          category_scores: Record<string, number>;
        }>;
      };

      const result = data?.results?.[0];
      if (!result) {
        return {
          verdict: 'PASS',
          confidence: 0.5,
          reasons: ['OpenAI Moderation: unexpected response format — check skipped'],
          findings: [],
        };
      }

      if (!result.flagged) {
        return {
          verdict: 'PASS',
          confidence: 1.0,
          reasons: ['OpenAI Moderation: content passed all moderation checks'],
          findings: [],
        };
      }

      const triggeredCategories = Object.entries(result.categories)
        .filter(([, flagged]) => flagged)
        .map(([cat]) => cat);

      const shouldBlock = triggeredCategories.some((c) => BLOCK_CATEGORIES.has(c));

      const findings: ReviewFinding[] = triggeredCategories.map((cat) => ({
        severity: BLOCK_CATEGORIES.has(cat) ? 'HIGH' : 'MEDIUM',
        category: 'HARMFUL_CONTENT',
        description: `OpenAI Moderation flagged category: ${cat} (score: ${(result.category_scores[cat] ?? 0).toFixed(3)})`,
      }));

      return {
        verdict: shouldBlock ? 'BLOCK' : 'WARN',
        confidence: 0.9,
        reasons: findings.map((f) => f.description),
        findings,
      };
    } catch (err) {
      clearTimeout(timeout);
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      return {
        verdict: 'PASS',
        confidence: 0.5,
        reasons: [
          isTimeout
            ? 'OpenAI Moderation timed out (8s) — skipped'
            : 'OpenAI Moderation network error — skipped',
        ],
        findings: [],
      };
    }
  }
}

export const openaiModerationAgent = new OpenAIModerationAgent();
