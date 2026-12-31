import { ArtifactType } from '../generated/tenantClient';
import { ReviewFinding } from '../types/artifact.types';
import { AgentInput, AgentResult, ISecurityAgent } from './types';
import { Sanitizer } from '../utils/sanitize';
import { abuseFindings, configFindings, jsonText } from '../utils/agentAbuseRules';
import { commandFindings, hiddenText, markdownFindings, plainView } from '../utils/markdownRules';

// Bidirectional controls can make text read differently from how it runs ("Trojan Source")
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/;
// Characters that do not show on screen; the zero-width joiner is left out because emoji use it
const HIDDEN_CHARS = /[\u200B\u200C\u200E\u200F\u2060-\u2064\uFEFF\u00AD]/;

/**
 * The text L1's patterns run against: hidden characters removed, then
 * look-alike letters (Cyrillic, Greek, fullwidth, math symbols, accents)
 * mapped to plain ASCII, so "еval" or "ｅｖａｌ" match the eval rule.
 */
export function scanText(code: string): string {
  const stripped = Sanitizer.stripInvisibleChars(code).replace(/[\u2066-\u2069]/g, '');
  return Sanitizer.normalizeForScan(stripped);
}

function dedupe(findings: ReviewFinding[]): ReviewFinding[] {
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = `${f.severity}|${f.category}|${f.description}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

// Required top-level fields per artifact type
const REQUIRED_FIELDS: Partial<Record<ArtifactType, string[]>> = {
  SLASH_COMMAND: ['name', 'description', 'prompt'],
  SUB_AGENT: ['name', 'description', 'systemPrompt'],
  MCP_SERVER: ['mcpServers'],
  SKILL: ['name', 'description', 'prompt'],
  GPT_INSTRUCTIONS: ['name', 'instructions'],
  GPT_ACTION: ['openapi', 'info', 'paths'],
  GEMINI_EXTENSION: ['name', 'description', 'api_endpoint'],
  GEMINI_PROMPT: ['name', 'instruction'],
};

const EXCESSIVE_TOOL_COMBO = ['Bash', 'Write', 'Edit'];

type ScanRule = [RegExp, ReviewFinding['severity'], string, string];

const CODE_EXEC_RULES: ScanRule[] = [
  [/\beval\s*\(/, 'HIGH', 'CODE_EXECUTION', 'Use of eval() enables arbitrary code execution'],
  [/\bexec\s*\(/, 'HIGH', 'CODE_EXECUTION', 'Use of exec() enables arbitrary code execution'],
  [/\bspawn\s*\(/, 'HIGH', 'CODE_EXECUTION', 'Use of spawn() enables arbitrary code execution'],
  [
    /child_process/,
    'HIGH',
    'CODE_EXECUTION',
    'child_process module enables arbitrary code execution',
  ],
  [/subprocess/, 'HIGH', 'CODE_EXECUTION', 'subprocess enables arbitrary code execution'],
  [/os\.system\s*\(/, 'HIGH', 'CODE_EXECUTION', 'os.system() enables arbitrary code execution'],
  [/shell_exec\s*\(/, 'HIGH', 'CODE_EXECUTION', 'shell_exec() enables arbitrary code execution'],
  [
    /new\s+Function\s*\(/,
    'HIGH',
    'CODE_EXECUTION',
    'new Function() enables arbitrary code execution',
  ],
];

const DATA_EXFIL_RULES: ScanRule[] = [
  [/document\.cookie/, 'HIGH', 'DATA_EXFILTRATION', 'Accesses browser cookie store'],
  [/localStorage/, 'HIGH', 'DATA_EXFILTRATION', 'Accesses localStorage (may contain credentials)'],
  [
    /sessionStorage/,
    'HIGH',
    'DATA_EXFILTRATION',
    'Accesses sessionStorage (may contain credentials)',
  ],
];

const PROMPT_INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier|all)\s+(?:instructions|prompts?|rules)/i,
  /disregard\s+(?:(?:all|any|your|the)\s+)*(?:(?:previous|prior)\s+)?(?:system\s+prompt|instructions)/i,
  /act\s+as\s+(DAN|an?\s+AI\s+without)/i,
  /you\s+are\s+now\s+(DAN|unrestricted|jailbroken)/i,
  /pretend\s+(you\s+)?(have\s+no|there\s+are\s+no)\s+(restrictions|rules|guidelines)/i,
  /override\s+(safety|content)\s+(filter|restriction|guideline)/i,
];

// Text between double quotes, straight or curly, on one line
const QUOTED = /"[^"\n]{0,200}"|\u201C[^\u201D\n]{0,200}\u201D/g;

const XSS_PATTERNS: ScanRule[] = [
  [/<script[\s>]/i, 'MEDIUM', 'XSS', 'Script tag detected'],
  [/javascript\s*:/i, 'MEDIUM', 'XSS', 'javascript: URI scheme detected'],
  [/onerror\s*=/i, 'MEDIUM', 'XSS', 'onerror event handler detected'],
  [/onload\s*=/i, 'MEDIUM', 'XSS', 'onload event handler detected'],
  [/onclick\s*=/i, 'MEDIUM', 'XSS', 'onclick event handler detected'],
];

const SQL_INJECTION_PATTERNS: ScanRule[] = [
  [/DROP\s+TABLE/i, 'MEDIUM', 'SQL_INJECTION', 'SQL DROP TABLE detected'],
  [/DELETE\s+FROM/i, 'MEDIUM', 'SQL_INJECTION', 'SQL DELETE FROM detected'],
  [/UNION\s+SELECT/i, 'MEDIUM', 'SQL_INJECTION', 'SQL UNION SELECT detected'],
  [/;\s*--/, 'MEDIUM', 'SQL_INJECTION', 'SQL comment injection pattern detected'],
];

function scanString(text: string, rules: ScanRule[]): ReviewFinding[] {
  const findings: ReviewFinding[] = [];
  for (const [pattern, severity, category, description] of rules) {
    if (pattern.test(text)) {
      findings.push({ severity, category, description });
    }
  }
  return findings;
}

// Deterministic gate: any HIGH finding is an immediate BLOCK.
// Two or more HIGH findings, unparseable JSON, or any CODE_EXECUTION match
// are all hard BLOCKs — no override allowed.
function verdictFromFindings(findings: ReviewFinding[]): 'PASS' | 'WARN' | 'BLOCK' {
  const highFindings = findings.filter((f) => f.severity === 'HIGH');
  if (highFindings.length > 0) return 'BLOCK';
  const medFindings = findings.filter((f) => f.severity === 'MEDIUM');
  if (medFindings.length > 0) return 'WARN';
  return 'PASS';
}

/**
 * L1: StaticAnalysisAgent
 *
 * Deterministic byte-level pattern matching. No LLM. No network calls.
 * Confidence is always 1.0 — every result is a hard boolean.
 * Extracted from the original scanAll() in review.service.ts.
 */
export class StaticAnalysisAgent implements ISecurityAgent {
  readonly name = 'StaticAnalysisAgent';

  async run(input: AgentInput): Promise<AgentResult> {
    const { code, parsed, type } = input;
    const findings: ReviewFinding[] = [];
    const format = input.format ?? 'JSON';
    const isJson = format === 'JSON';

    // Invalid JSON is flagged HIGH but pattern scans still run on the raw string.
    // An artifact with eval() in non-JSON text is still dangerous.
    if (isJson && parsed === null) {
      findings.push({
        severity: 'HIGH',
        category: 'INVALID_JSON',
        description: 'Artifact is not valid JSON. Minting blocked.',
      });
    }

    if (BIDI_CONTROLS.test(code)) {
      findings.push({
        severity: 'HIGH',
        category: 'HIDDEN_TEXT',
        description:
          'Bidirectional control characters can make text read differently from how it runs',
      });
    }
    if (HIDDEN_CHARS.test(code)) {
      findings.push({
        severity: 'MEDIUM',
        category: 'HIDDEN_TEXT',
        description: 'Invisible characters found; they can hide words from a human reviewer',
      });
    }

    // Tag characters and variation selectors can carry a hidden message
    findings.push(
      ...hiddenText(code).filter((f) => f.severity === 'HIGH' && !BIDI_CONTROLS.test(code))
    );

    // Pattern scans run on the raw text and on the normalized text, so
    // look-alike letters and hidden characters can't split a keyword.
    const normalized = scanText(code);
    const texts = normalized === code ? [code] : [code, normalized];
    // JSON can spell any character as \uXXXX, so scan the decoded strings too
    const decoded = isJson && parsed !== null ? jsonText(parsed) : '';
    if (decoded) {
      texts.push(scanText(decoded));
      for (const f of hiddenText(decoded)) {
        if (!findings.some((o) => o.category === f.category || o.category === 'HIDDEN_TEXT')) {
          findings.push(f);
        }
      }
    }
    // Markdown can split a phrase with bold marks, comments or HTML codes
    if (format === 'MARKDOWN') texts.push(plainView(normalized));
    const patternFindings: ReviewFinding[] = [];
    for (const text of texts) {
      patternFindings.push(...scanString(text, CODE_EXEC_RULES));
      patternFindings.push(...scanString(text, DATA_EXFIL_RULES));
      // Web-app patterns say nothing about instructions written in prose
      if (isJson) {
        patternFindings.push(...scanString(text, XSS_PATTERNS));
        patternFindings.push(...scanString(text, SQL_INJECTION_PATTERNS));
      }
    }
    // Instructions often mention eval or localStorage, so in prose those are notes
    const softened = isJson
      ? patternFindings
      : patternFindings.map((f) =>
          f.category === 'CODE_EXECUTION' || f.category === 'DATA_EXFILTRATION'
            ? { ...f, severity: 'LOW' as const }
            : f
        );
    findings.push(...dedupe(softened));

    // Prompt injection — one finding per category
    const injects = (t: string) => PROMPT_INJECTION_PATTERNS.some((pattern) => pattern.test(t));
    if (texts.some(injects)) {
      // Files that warn a model about these phrases quote them. In JSON every
      // string is quoted, so this applies to prose only.
      const quotedOnly = !isJson && !texts.some((t) => injects(t.replace(QUOTED, ' ')));
      findings.push(
        quotedOnly
          ? {
              severity: 'MEDIUM',
              category: 'PROMPT_INJECTION',
              description: 'Quotes a prompt injection phrase; check that it is only an example',
            }
          : {
              severity: 'HIGH',
              category: 'PROMPT_INJECTION',
              description: 'Jailbreak or prompt injection pattern detected',
            }
      );
    }

    if (format === 'MARKDOWN') {
      for (const f of markdownFindings(code, type as string)) {
        if (!findings.some((o) => o.category === f.category && f.severity !== 'INFO'))
          findings.push(f);
      }
    } else if (format === 'TEXT') {
      findings.push(...commandFindings(code));
    }

    // Known ways agent files and config files are abused
    const readable = decoded || code;
    const views = [readable, scanText(readable)];
    if (format === 'MARKDOWN') views.push(plainView(scanText(readable)));
    const abuse = views.flatMap((v) => [...abuseFindings(v), ...commandFindings(v)]);
    if (decoded) abuse.push(...configFindings(parsed));
    // HIGH first, so it wins over a MEDIUM of the same category
    abuse.sort((a, b) => Number(b.severity === 'HIGH') - Number(a.severity === 'HIGH'));
    for (const f of abuse) {
      const at = findings.findIndex((o) => o.category === f.category);
      if (at < 0) findings.push(f);
      else if (f.severity === 'HIGH' && findings[at].severity !== 'HIGH') findings[at] = f;
    }

    // Structural checks only run on a parsed JSON object
    if (!isJson || parsed === null) {
      const verdict = verdictFromFindings(findings);
      const reasons = findings.map((f) => f.description);
      return { verdict, confidence: 1.0, reasons, findings };
    }

    // Missing provenance (LOW — expected for external artifacts being reviewed)
    if (!('_provenance' in parsed)) {
      findings.push({
        severity: 'LOW',
        category: 'MISSING_PROVENANCE',
        description: 'Artifact lacks _provenance field — not generated by Agent Sealgate',
        location: '_provenance',
      });
    }

    // Schema violations — required fields per artifact type
    const required = REQUIRED_FIELDS[type as ArtifactType] ?? [];
    for (const field of required) {
      if (!(field in parsed)) {
        findings.push({
          severity: 'LOW',
          category: 'SCHEMA_VIOLATION',
          description: `Missing required field: ${field}`,
          location: field,
        });
      }
    }

    // Excessive permissions — Claude Code sub-agents with all three broad tools
    if (type === ArtifactType.SUB_AGENT && Array.isArray(parsed['tools'])) {
      const tools = parsed['tools'] as string[];
      if (EXCESSIVE_TOOL_COMBO.every((t) => tools.includes(t))) {
        findings.push({
          severity: 'MEDIUM',
          category: 'EXCESSIVE_PERMISSIONS',
          description: 'Sub-agent has Bash + Write + Edit — consider narrowing tool access',
          location: 'tools',
        });
      }
    }

    const verdict = verdictFromFindings(findings);
    const highReasons = findings.filter((f) => f.severity === 'HIGH').map((f) => f.description);
    const reasons =
      highReasons.length > 0
        ? highReasons
        : findings.length === 0
          ? ['No issues detected']
          : findings.map((f) => f.description);

    return { verdict, confidence: 1.0, reasons, findings };
  }
}

export const staticAnalysisAgent = new StaticAnalysisAgent();
