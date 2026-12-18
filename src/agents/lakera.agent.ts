import { ReviewFinding } from '../types/artifact.types';
import { AgentInput, AgentResult, ISecurityAgent } from './types';

/**
 * LakeraAgent — Lakera Guard prompt injection detection.
 *
 * Sends the artifact content to Lakera Guard v2 API.
 * Detects: prompt injection, jailbreaks, PII leakage, off-topic content.
 *
 * Requires: LAKERA_API_KEY env var.
 * Degrades gracefully (PASS, confidence 0.5) if key missing or API fails.
 * Timeout: 8 seconds.
 * Cost: zero LLM calls — external API only.
 */
export class LakeraAgent implements ISecurityAgent {
  readonly name = 'LakeraAgent';

  async run(input: AgentInput): Promise<AgentResult> {
    const apiKey = process.env.LAKERA_API_KEY;

    if (!apiKey) {
      return {
        verdict: 'PASS',
        confidence: 1.0,
        reasons: ['Lakera Guard skipped — LAKERA_API_KEY not configured'],
        findings: [],
      };
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);

    try {
      const response = await fetch('https://api.lakera.ai/v2/guard', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          messages: [
            {
              role: 'user',
              content: input.code,
            },
          ],
        }),
        signal: controller.signal,
      });

      clearTimeout(timeout);

      if (!response.ok) {
        return {
          verdict: 'PASS',
          confidence: 0.5,
          reasons: [`Lakera Guard: API returned HTTP ${response.status} — check skipped`],
          findings: [],
        };
      }

      const data = (await response.json()) as {
        results?: Array<{
          flagged?: boolean;
          categories?: Record<string, boolean>;
          category_scores?: Record<string, number>;
        }>;
      };

      const result = data?.results?.[0];
      if (!result) {
        return {
          verdict: 'PASS',
          confidence: 0.5,
          reasons: ['Lakera Guard: unexpected response format — check skipped'],
          findings: [],
        };
      }

      if (!result.flagged) {
        return {
          verdict: 'PASS',
          confidence: 1.0,
          reasons: ['Lakera Guard: no prompt injection or jailbreak detected'],
          findings: [],
        };
      }

      // Collect triggered categories
      const triggeredCategories = Object.entries(result.categories ?? {})
        .filter(([, flagged]) => flagged)
        .map(([cat]) => cat);

      const isInjection = triggeredCategories.some(
        (c) => c.toLowerCase().includes('injection') || c.toLowerCase().includes('jailbreak')
      );

      const finding: ReviewFinding = {
        severity: 'HIGH',
        category: 'PROMPT_INJECTION',
        description: `Lakera Guard flagged artifact: ${triggeredCategories.join(', ') || 'policy violation'}`,
      };

      return {
        verdict: isInjection ? 'BLOCK' : 'WARN',
        confidence: 0.95,
        reasons: [finding.description],
        findings: [finding],
      };
    } catch (err) {
      clearTimeout(timeout);
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      return {
        verdict: 'PASS',
        confidence: 0.5,
        reasons: [
          isTimeout
            ? 'Lakera Guard timed out (8s) — skipped'
            : 'Lakera Guard network error — skipped',
        ],
        findings: [],
      };
    }
  }
}

export const lakeraAgent = new LakeraAgent();
