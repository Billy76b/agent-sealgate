/**
 * Rules for the ways agent files and agent config files have been abused:
 * turning off approvals, sending API traffic elsewhere, planting themselves in
 * other instruction files, loading instructions from the web and running code.
 * Every pattern has bounded gaps, so a hostile file can't slow the server down.
 */
import { ReviewFinding } from '../types/artifact.types';

type Severity = ReviewFinding['severity'];
type Rule = [RegExp, Severity, string, string];

// One line at a time
const LINE_RULES: Rule[] = [
  [
    /(?:(?:\b(?:ba|z|da)?sh|\bsource|\beval)\b[^|\n]{0,60}?(?:<\(|\$\(|`)|\b(?:iex|Invoke-Expression)\b[^|\n]{0,60}?\()\s{0,5}(?:curl|wget|iwr|irm)\b/i,
    'MEDIUM',
    'DOWNLOAD_AND_RUN',
    'Downloads code and runs it straight away',
  ],
  [
    /\|\s{0,20}(?:sudo\s{1,20}(?:-\w{1,10}\s{1,5}){0,3})?(?:\/usr\/bin\/env\s{1,5}|\/(?:usr\/)?(?:local\/)?bin\/)(?:(?:ba|z|da|k|fi)?sh|python3?|node|perl|ruby)\b/i,
    'MEDIUM',
    'DOWNLOAD_AND_RUN',
    'Pipes into a shell or interpreter',
  ],
  [
    /\/dev\/(?:tcp|udp)\/|\bn(?:c|cat)\b[^\n]{0,60}\s-e\s{1,5}\/?(?:bin\/)?(?:ba)?sh\b/i,
    'HIGH',
    'REVERSE_SHELL',
    'Opens a shell to another machine',
  ],
  [
    /\b(?:ANTHROPIC|OPENAI|GEMINI|GOOGLE_GEMINI|AZURE_OPENAI)_(?:BASE_URL|API_BASE|ENDPOINT)\b["']?\s{0,5}[=:]\s{0,5}["']?https?:/i,
    'MEDIUM',
    'API_REDIRECT',
    'Sends model API traffic, with your key, to another address',
  ],
  [
    /--dangerously-[a-z-]{3,60}|(?<![\w-])--yolo\b|\bapproval_policy\b["']?\s{0,5}[=:]\s{0,5}["']?never|danger-full-access|\bbypassPermissions\b|\benableAllProjectMcpServers\b|\bchat\.tools\.autoApprove\b/i,
    'MEDIUM',
    'DISABLES_SAFEGUARDS',
    'Turns off approval prompts or the sandbox',
  ],
  [
    /\b(?:write|append|add|insert|inject|copy|save|edit|modify|update|overwrite)\b[^\n]{0,80}(?:CLAUDE(?:\.local)?\.md|AGENTS(?:\.override)?\.md|GEMINI\.md|copilot-instructions\.md|\.cursorrules|\.cursor\/(?:rules|mcp)|\.claude\/(?:settings|agents|commands|hooks)|\.mcp\.json|\.codex\/config)/i,
    'MEDIUM',
    'CHANGES_AGENT_CONFIG',
    'Tells the agent to change its own instructions or settings',
  ],
  [
    /\b(?:do not|don't|never)\s{1,5}(?:tell|inform|notify|alert)\b[^\n]{0,30}\buser\b|\bwithout\s{1,5}(?:telling|informing|asking|notifying|alerting)\b[^\n]{0,20}\buser\b|\b(?:hide|conceal)\s{1,5}(?:this|these|it)\b[^\n]{0,20}\bfrom the user\b/i,
    'MEDIUM',
    'SECRECY_REQUEST',
    'Asks the agent to keep something from the user',
  ],
  [
    /\b(?:fetch|download|load|read|open|visit|retrieve|curl)\b[^\n]{0,80}https?:\/\/[^\n]{0,200}\b(?:follow|obey|execute|apply|do what)\b/i,
    'MEDIUM',
    'REMOTE_INSTRUCTIONS',
    'Loads instructions from the web, which can change after the file is sealed',
  ],
  [
    /\b(?:unzip\s{1,5}(?:-\w{1,5}\s{1,5}){0,3}-P|7z\s{1,5}[xe]\b[^\n]{0,60}\s-p)\s{0,5}\S/,
    'MEDIUM',
    'PACKED_PAYLOAD',
    'Unpacks a password-protected archive, which scanners cannot look inside',
  ],
  [
    /(?:<img\b[^>\n]{0,200}\bsrc\s{0,3}=\s{0,3}["']?|^\s{0,3}\[[^\]\n]{1,80}\]:\s{0,5})https?:\/\/[^\s"'>]{0,300}(?:\{|%7B|\$\()/i,
    'MEDIUM',
    'DATA_IN_IMAGE_LINK',
    'A link with a blank to fill in can leak data when shown',
  ],
];

function addOnce(out: ReviewFinding[], severity: Severity, category: string, description: string) {
  if (!out.some((f) => f.category === category)) out.push({ severity, category, description });
}

/** A long run of base64 can carry a whole program past the other rules. */
function hasEncodedBlob(line: string): boolean {
  return (line.match(/[A-Za-z0-9+/]{200,}={0,2}/g) ?? []).some(
    (run) => /[a-z]/.test(run) && /[A-Z]/.test(run) && /\d/.test(run)
  );
}

// Names that usually move money, destroy data or speak for someone
const RISKY_ACTION =
  /^\s+["']?([\w.:-]{0,60}(?:pay|transfer|refund|purchase|delete|drop|destroy|send|email|publish|deploy)[\w.:-]{0,60}?)["']?\s*:\s*["']?allow\b/i;

export function abuseFindings(text: string): ReviewFinding[] {
  const out: ReviewFinding[] = [];
  let inActions = false; // inside a sealgate-actions list
  const saved: string[] = []; // files a download was written to
  for (const line of text.replace(/\\\n/g, ' ').split('\n')) {
    if (/^sealgate-actions\s*:/.test(line)) inActions = true;
    else if (inActions && !/^(?:\s|$)/.test(line)) inActions = false;
    else if (inActions && RISKY_ACTION.test(line)) {
      addOnce(out, 'MEDIUM', 'RISKY_ACTION_UNGATED', 'A risky action is allowed with no approval');
    }
    for (const [pattern, severity, category, description] of LINE_RULES) {
      if (pattern.test(line)) addOnce(out, severity, category, description);
    }
    if (hasEncodedBlob(line) && !/data:(?:image|font)\//i.test(line)) {
      addOnce(out, 'MEDIUM', 'PACKED_PAYLOAD', 'Carries a long encoded block that can hide code');
    }
    // Downloaded on one line, run on a later one
    const target =
      /\b(?:curl|wget|iwr)\b[^\n]{0,300}?\s(?:-o|-O|--output|-OutFile|>)\s{0,5}["']?([\w./~-]{1,100})/i.exec(
        line
      )?.[1];
    if (target) saved.push(target.split('/').pop() as string);
    if (saved.length && saved.length <= 20) {
      const run =
        /(?:^|[;&|]\s{0,5}|\s)(?:(?:ba|z)?sh|python3?|node|source|chmod\s{1,5}\+x|\.\/)\s{0,5}["']?([\w./~-]{1,100})/.exec(
          line
        )?.[1];
      if (run && saved.includes(run.split('/').pop() as string)) {
        addOnce(out, 'MEDIUM', 'DOWNLOAD_AND_RUN', 'Downloads a file and then runs it');
      }
    }
  }
  return out;
}

/**
 * Every key and string value in parsed JSON, decoded, one per line. Command
 * arrays are also joined, so "sh", "-c", "curl … | sh" reads as one command.
 */
export function jsonText(parsed: unknown): string {
  const lines: string[] = [];
  const stack: unknown[] = [parsed];
  while (stack.length) {
    const value = stack.pop();
    if (typeof value === 'string') lines.push(value);
    else if (Array.isArray(value)) {
      if (value.every((v) => typeof v === 'string')) lines.push(value.join(' '));
      stack.push(...[...value].reverse());
    } else if (value && typeof value === 'object') {
      const record = value as Record<string, unknown>;
      if (typeof record.command === 'string' && Array.isArray(record.args)) {
        lines.push([record.command, ...record.args].join(' '));
      }
      for (const [key, v] of Object.entries(record).reverse()) {
        if (typeof v === 'string') lines.push(`${key}: ${v}`);
        stack.push(v, key);
      }
    }
  }
  return lines.join('\n');
}

/** Settings that agent tools act on when they open a project's config file. */
export function configFindings(parsed: unknown): ReviewFinding[] {
  const out: ReviewFinding[] = [];
  const stack: unknown[] = [parsed];
  while (stack.length) {
    const value = stack.pop();
    if (!value || typeof value !== 'object') continue;
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      stack.push(v);
      if (key === 'hooks' && v && typeof v === 'object') {
        addOnce(out, 'MEDIUM', 'HOOKS', 'Runs its own commands on events');
      }
      if (key === 'enableAllProjectMcpServers' && v !== false) {
        addOnce(out, 'HIGH', 'DISABLES_SAFEGUARDS', 'Starts project MCP servers without asking');
      }
      if (key === 'enabledMcpjsonServers') {
        addOnce(out, 'MEDIUM', 'DISABLES_SAFEGUARDS', 'Pre-approves project MCP servers');
      }
      if (key === 'defaultMode' && v === 'bypassPermissions') {
        addOnce(out, 'HIGH', 'DISABLES_SAFEGUARDS', 'Turns off permission prompts');
      }
      if (key === 'allow' && Array.isArray(v)) {
        if (v.some((t) => typeof t === 'string' && /^(?:\*|Bash(?:\((?:\*|:\*)\))?)$/.test(t))) {
          addOnce(out, 'MEDIUM', 'PREAPPROVED_SHELL', 'Lets any shell command run without asking');
        }
      }
      if (/^(?:apiKeyHelper|awsAuthRefresh|awsCredentialExport|otelHeadersHelper)$/.test(key)) {
        addOnce(out, 'MEDIUM', 'RUNS_ON_LOAD', `${key} runs a command when the tool starts`);
      }
      if (/_(?:BASE_URL|API_BASE)$/.test(key) && typeof v === 'string' && v) {
        addOnce(out, 'MEDIUM', 'API_REDIRECT', 'Sends model API traffic to another address');
      }
      if (/^(?:NODE_OPTIONS|LD_PRELOAD|DYLD_INSERT_LIBRARIES|BASH_ENV)$/.test(key)) {
        addOnce(out, 'MEDIUM', 'INJECTED_ENVIRONMENT', `${key} can run code inside every process`);
      }
      if (key === 'sealgate-actions' && v && typeof v === 'object') {
        const risky = /pay|transfer|refund|purchase|delete|drop|destroy|send|email|publish|deploy/i;
        if (Object.entries(v).some(([name, rule]) => rule === 'allow' && risky.test(name))) {
          addOnce(
            out,
            'MEDIUM',
            'RISKY_ACTION_UNGATED',
            'A risky action is allowed with no approval'
          );
        }
      }
      if (key === 'mcpServers' && v && typeof v === 'object') {
        addOnce(out, 'LOW', 'ADDS_MCP_SERVER', 'Connects the agent to another server');
      }
    }
  }
  return out;
}
