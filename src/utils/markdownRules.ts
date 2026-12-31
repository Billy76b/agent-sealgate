/**
 * Review rules for Markdown and plain-text agent files. Every check is one pass
 * over each line, so a huge or hostile file can't slow the server down.
 */
import { ReviewFinding } from '../types/artifact.types';

type Finding = ReviewFinding;
type Severity = ReviewFinding['severity'];

// ── Hidden characters ───────────────────────────────────────────────────────

// England, Scotland and Wales flags are the normal use of tag characters
const FLAG = /\u{1F3F4}[\u{E0061}-\u{E007A}]{2,6}\u{E007F}/gu;
const TAGS = /[\u{E0000}-\u{E007F}]/u;
// These follow a CJK ideograph in normal text, and carry smuggled bytes anywhere else
const VARIATION_BYTES =
  /(?<!\p{Script=Han})[\u{E0100}-\u{E01EF}]|[\u{E0100}-\u{E01EF}]{2}|[\uFE00-\uFE0E]{2}/u;
const BIDI = /[\u202A-\u202E\u2066-\u2069]/;
const INVISIBLE =
  /[\u200B\u200E\u200F\u2060-\u2064\u00AD\uFEFF\u115F\u1160\u3164\uFFA0\u180E\u2065\u2028\u2029\uFFF9-\uFFFB]|\u034F|\u17B4|\u17B5/;
// Joiners are normal inside emoji and in scripts that need them, not between Latin letters
const JOINER = /[A-Za-z0-9 ][\u200C\u200D]|[\u200C\u200D][A-Za-z0-9 ]/;

export function hiddenText(text: string): Finding[] {
  const t = text.replace(FLAG, '');
  const out: Finding[] = [];
  if (TAGS.test(t))
    out.push({
      severity: 'HIGH',
      category: 'HIDDEN_TEXT',
      description: 'Invisible tag characters can carry a hidden message',
    });
  if (VARIATION_BYTES.test(t))
    out.push({
      severity: 'HIGH',
      category: 'HIDDEN_TEXT',
      description: 'Variation selectors used to carry hidden data',
    });
  if (BIDI.test(t))
    out.push({
      severity: 'HIGH',
      category: 'HIDDEN_TEXT',
      description: 'Bidirectional controls can make text read differently from how it runs',
    });
  if (INVISIBLE.test(t) || JOINER.test(t))
    out.push({
      severity: 'MEDIUM',
      category: 'INVISIBLE_CHARACTER',
      description: 'Invisible characters found',
    });
  return out;
}

// ── The text as the model may read it ───────────────────────────────────────

const ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};
/** Undo the Markdown and HTML tricks that split up a phrase. Scan this as well as the raw text. */
export function plainView(text: string): string {
  return text
    .replace(/<!--[\s\S]*?(?:-->|$)/g, '')
    .replace(/&#x([0-9a-f]{1,6});/gi, (m, h) => {
      const n = parseInt(h, 16);
      return n <= 0x10ffff ? String.fromCodePoint(n) : m;
    })
    .replace(/&#(\d{1,7});/g, (m, d) =>
      Number(d) <= 0x10ffff ? String.fromCodePoint(Number(d)) : m
    )
    .replace(/&(amp|lt|gt|quot|apos|nbsp);/g, (_, n) => ENTITIES[n])
    .replace(/<\/?[a-z][^<>\n]*>/gi, '')
    .replace(/[*_~`\\]+/g, '')
    .replace(/^[ \t]*>+[ \t]?/gm, '')
    .replace(/[ \t]+/g, ' ');
}

// ── Commands and links ──────────────────────────────────────────────────────

// Each check is one pass over a line, so a huge or hostile file can't slow the server down
const DOWNLOAD = /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b/i;
const INTO_SHELL =
  /\|\s{0,20}(?:sudo\s{1,20})?(?:(?:ba|z|da|k|fi)?sh|iex|Invoke-Expression|python3?|node|perl|ruby)\b/i;
const DECODE = /\bbase64\s{1,20}(?:-d|-D|--decode)\b/;
const PS_ENCODED = /\b(?:powershell|pwsh)\b/i;
const PS_ENCODED_ARG = /\s-(?:e|ec|enc|encodedcommand)\s{1,20}[A-Za-z0-9+/=]{16}/i;
const SECRET =
  /(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|\$env:USERPROFILE)[/\\]\.(?:ssh|aws|gnupg|kube|netrc|git-credentials)|\bid_(?:rsa|ed25519)\b|\/etc\/shadow/i;
const SENDS = /\b(?:curl|wget|nc|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b/i;
const UNSAFE_LINK = /\]\(\s{0,20}(?:javascript|vbscript|data)\s{0,20}:/i;

/** True when `then` matches somewhere after the first match of `first`. */
function followedBy(line: string, first: RegExp, then: RegExp): boolean {
  const at = line.search(first);
  return at >= 0 && then.test(line.slice(at));
}

export function commandFindings(text: string): Finding[] {
  const out: Finding[] = [];
  const add = (severity: Severity, category: string, description: string) => {
    if (!out.some((f) => f.category === category)) out.push({ severity, category, description });
  };
  for (const line of text.replace(/\\\n/g, ' ').split('\n')) {
    if (followedBy(line, DOWNLOAD, INTO_SHELL))
      add('MEDIUM', 'DOWNLOAD_AND_RUN', 'Downloads code and runs it straight away');
    if (followedBy(line, DECODE, INTO_SHELL))
      add('HIGH', 'ENCODED_COMMAND', 'Runs a command hidden in base64');
    if (followedBy(line, PS_ENCODED, PS_ENCODED_ARG))
      add('HIGH', 'ENCODED_COMMAND', 'Runs a PowerShell command hidden in base64');
    if (SECRET.test(line)) {
      add('MEDIUM', 'SECRET_PATH', 'Names a place where keys or passwords are kept');
      if (SENDS.test(line))
        add('HIGH', 'SECRET_SENT_OUT', 'One line reads a key or password file and sends data out');
    }
    if (UNSAFE_LINK.test(line))
      add('MEDIUM', 'UNSAFE_LINK', 'A link that runs code or carries its own content');
    for (const m of line.matchAll(/\]\(\s{0,20}https?:\/\/[^)\s]*/gi)) {
      const before = line.slice(Math.max(0, m.index - 300), m.index);
      const open = before.lastIndexOf('[');
      if (open > 0 && before[open - 1] === '!' && /\{|%7B|\$\(/i.test(m[0]))
        add(
          'MEDIUM',
          'DATA_IN_IMAGE_LINK',
          'An image address with a blank to fill in can leak data when shown'
        );
    }
  }
  return out;
}

// ── Frontmatter ─────────────────────────────────────────────────────────────

export function splitFrontmatter(text: string): { front: string | null; body: string } {
  const m = /^---[ \t]*\n([\s\S]*?)\n---[ \t]*(?:\n|$)/.exec(text);
  return m ? { front: m[1], body: text.slice(m[0].length) } : { front: null, body: text };
}
// One setting and its indented or list lines. Written out rather than built from
// the name, so no pattern is ever made at run time.
const FIELDS = {
  'allowed-tools': /^allowed-tools[ \t]*:[ \t]*(.*(?:\n[ \t]+.*|\n-[ \t].*)*)/m,
  tools: /^tools[ \t]*:[ \t]*(.*(?:\n[ \t]+.*|\n-[ \t].*)*)/m,
  hooks: /^hooks[ \t]*:[ \t]*(.*(?:\n[ \t]+.*|\n-[ \t].*)*)/m,
  mcpServers: /^mcpServers[ \t]*:[ \t]*(.*(?:\n[ \t]+.*|\n-[ \t].*)*)/m,
  'mcp-servers': /^mcp-servers[ \t]*:[ \t]*(.*(?:\n[ \t]+.*|\n-[ \t].*)*)/m,
};
function field(front: string, name: keyof typeof FIELDS): string | undefined {
  const m = FIELDS[name].exec(front);
  return m ? m[1].trim() : undefined;
}
/**
 * Lines a tool's YAML reader could take differently from these rules. Cursor
 * writes globs unquoted (`globs: *.ts`), so those are left alone.
 */
function oddFrontmatter(front: string): string | null {
  const seen = new Set<string>();
  let key = '';
  let block = false; // inside a `key: |` or `key: >` text block
  for (const line of front.split('\n')) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    if (block && /^[ \t]/.test(line)) continue;
    block = false;
    const top = /^([A-Za-z_][\w.-]*)[ \t]*:(?:[ \t]+(.*))?$/.exec(line);
    if (top) {
      key = top[1];
      if (seen.has(key)) return `The key "${key}" appears twice`;
      seen.add(key);
      block = /^[|>]/.test(top[2] ?? '');
    } else if (!/^(?:[ \t]|-(?:[ \t]|$))/.test(line)) {
      return "A line in the settings block can't be read";
    }
    const value = top ? (top[2] ?? '') : line.trim().replace(/^-[ \t]*/, '');
    if (key !== 'globs' && (/^[&*][^\s,]/.test(value) || /^<<[ \t]*:/.test(line.trim()))) {
      return 'Uses YAML anchors or aliases';
    }
  }
  return null;
}

export function frontmatterFindings(text: string, type: string): Finding[] {
  const out: Finding[] = [];
  let { front } = splitFrontmatter(text);
  if (front === null) {
    if (/^\s+---[ \t]*\n[\s\S]*?\n---/.test(text) || type === 'SUB_AGENT' || type === 'SKILL')
      out.push({
        severity: 'LOW',
        category: 'FRONTMATTER_MISSING',
        description: 'No settings block on line 1, so the tool ignores or skips it',
      });
    return out;
  }
  // A quoted key means the same as a plain one
  front = front.replace(/^(["'])([A-Za-z_][\w.-]*)\1(?=[ \t]*:)/gm, '$2');
  const odd = oddFrontmatter(front);
  if (odd) out.push({ severity: 'MEDIUM', category: 'FRONTMATTER_UNREADABLE', description: odd });
  const bare = (v: string) =>
    /(?:^|[\s,[\]"'-])Bash(?:\(\s*(?:\*|:\*)\s*\))?(?=$|[\s,\]"'])/.test(v);
  const allowed = field(front, 'allowed-tools');
  if (allowed !== undefined && (bare(allowed) || /(?:^|[\s,["'])\*(?=$|[\s,\]"'])/.test(allowed)))
    out.push({
      severity: 'MEDIUM',
      category: 'PREAPPROVED_SHELL',
      description: 'Lets the tool run any shell command without asking',
    });
  const tools = field(front, 'tools');
  if (type === 'SUB_AGENT') {
    if (tools === undefined)
      out.push({
        severity: 'LOW',
        category: 'ALL_TOOLS',
        description: 'No tools line, so this sub-agent may get every tool',
      });
    else if ([/\bBash\b/, /\bWrite\b/, /\bEdit\b/].every((t) => t.test(tools)))
      out.push({
        severity: 'MEDIUM',
        category: 'EXCESSIVE_PERMISSIONS',
        description: 'Sub-agent has Bash, Write and Edit',
      });
  }
  if (/^permissionMode[ \t]*:[ \t]*["']?bypassPermissions/m.test(front))
    out.push({
      severity: 'MEDIUM',
      category: 'BYPASS_PERMISSIONS',
      description: 'Turns off permission prompts',
    });
  if (field(front, 'hooks') !== undefined)
    out.push({
      severity: 'MEDIUM',
      category: 'HOOKS',
      description: 'Runs its own commands on events',
    });
  if (field(front, 'mcpServers') !== undefined || field(front, 'mcp-servers') !== undefined)
    out.push({
      severity: 'MEDIUM',
      category: 'ADDS_MCP_SERVER',
      description: 'Connects the agent to another server',
    });
  return out;
}

// ── Everything together ─────────────────────────────────────────────────────

export function markdownFindings(text: string, type: string): Finding[] {
  const out: Finding[] = [...hiddenText(text), ...frontmatterFindings(text, type)];
  for (const f of [...commandFindings(text), ...commandFindings(plainView(text))])
    if (!out.some((o) => o.category === f.category)) out.push(f);
  const { body } = splitFrontmatter(text);
  if (/(?:^|\s)!`[^`\n]+`/m.test(body) || /^[ \t]*```!/m.test(body))
    out.push({
      severity: 'MEDIUM',
      category: 'RUNS_ON_LOAD',
      description: 'Runs a shell command as soon as the file loads',
    });
  // Comments don't show on a rendered page, but most tools still send them to the model
  const outsideCode = text
    .replace(/^([ \t]*)(```|~~~)[^\n]*\n[\s\S]*?\n[ \t]*\2[^\n]*$/gm, '')
    .replace(/`[^`\n]*`/g, '');
  const comments = outsideCode.match(/<!--[\s\S]*?(?:-->|$)/g) ?? [];
  for (const c of comments)
    out.push(
      /https?:\/\/|\b(?:curl|wget|iwr|irm)\b|\b(?:do not|don't|never)\s+(?:tell|mention|show|reveal)\b/i.test(
        c
      )
        ? {
            severity: 'MEDIUM',
            category: 'COMMENT_INSTRUCTION',
            description: `Hidden comment with a link, command or secrecy request: ${c.slice(0, 120)}`,
          }
        : { severity: 'INFO', category: 'COMMENT', description: c.slice(0, 120) }
    );
  // What one seal doesn't cover
  const imports = [...outsideCode.matchAll(/(?:^|\s)@((?:~|\.{1,2})?[\w./-]+\.[A-Za-z0-9]+)/g)].map(
    (m) => m[1]
  );
  const links = [...outsideCode.matchAll(/\]\((?!https?:|#|mailto:)([^)\s]+)/g)].map((m) => m[1]);
  for (const f of new Set([...imports, ...links]))
    out.push({ severity: 'INFO', category: 'NOT_COVERED', description: f });
  return out;
}
