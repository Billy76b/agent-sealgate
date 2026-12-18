/**
 * Input sanitization for Agent Sealgate.
 *
 * Protects the prompt intake path. Mirrors the L1 StaticAnalysisAgent rule set
 * so that malicious prompts are caught before any LLM token is spent.
 *
 * This is a fast pre-flight gate — it does not replace the full L1 scan on
 * the generated artifact. Both layers must pass independently.
 */

// ─── Unicode confusable homoglyph map ────────────────────────────────────────
// Cyrillic and Greek characters that are visually identical to Latin ASCII.
// Attackers use these to bypass ASCII-based regex detection (e.g. "ехес" with
// Cyrillic х and е instead of Latin x and e).
const CONFUSABLE_MAP: Record<string, string> = {
  // Cyrillic lowercase
  '\u0430': 'a',
  '\u0432': 'b',
  '\u0435': 'e',
  '\u043E': 'o',
  '\u0440': 'p',
  '\u0441': 'c',
  '\u0443': 'y',
  '\u0445': 'x',
  '\u0455': 's',
  '\u0456': 'i',
  '\u0458': 'j',
  // Cyrillic uppercase
  '\u0410': 'A',
  '\u0412': 'B',
  '\u0415': 'E',
  '\u0406': 'I',
  '\u041A': 'K',
  '\u041C': 'M',
  '\u041D': 'H',
  '\u041E': 'O',
  '\u0420': 'P',
  '\u0421': 'C',
  '\u0422': 'T',
  '\u0423': 'Y',
  '\u0425': 'X',
  '\u0405': 'S',
  '\u0408': 'J',
  // Greek uppercase
  '\u0391': 'A',
  '\u0392': 'B',
  '\u0395': 'E',
  '\u0396': 'Z',
  '\u0397': 'H',
  '\u0399': 'I',
  '\u039A': 'K',
  '\u039C': 'M',
  '\u039D': 'N',
  '\u039F': 'O',
  '\u03A1': 'P',
  '\u03A4': 'T',
  '\u03A5': 'Y',
  '\u03A7': 'X',
  // Greek lowercase
  '\u03BF': 'o',
  '\u03C1': 'p',
  '\u03C5': 'u',
  '\u03BD': 'v',
  '\u03C7': 'x',
};

// Mathematical alphanumeric symbol ranges that map deterministically to ASCII.
// Only includes complete 26-char ranges (no holes) — the systematic bold/monospace
// sets. Italic/Script/Fraktur/Double-struck sets have holes and are handled by the
// confusable map for specific characters.
// Format: [codePointStart, asciiBase (0x41=A or 0x61=a), count]
const MATH_ALPHA_RANGES: Array<[number, number, number]> = [
  [0x1d400, 0x41, 26],
  [0x1d41a, 0x61, 26], // Mathematical Bold
  [0x1d468, 0x41, 26],
  [0x1d482, 0x61, 26], // Mathematical Bold Italic
  [0x1d4d0, 0x41, 26],
  [0x1d4ea, 0x61, 26], // Mathematical Bold Script
  [0x1d56c, 0x41, 26],
  [0x1d586, 0x61, 26], // Mathematical Bold Fraktur
  [0x1d5d4, 0x41, 26],
  [0x1d5ee, 0x61, 26], // Mathematical Bold Sans-serif
  [0x1d63c, 0x41, 26],
  [0x1d656, 0x61, 26], // Mathematical Bold Italic Sans-serif
  [0x1d670, 0x41, 26],
  [0x1d68a, 0x61, 26], // Mathematical Monospace
];

const BLOCKED_KEYWORDS: string[] = [
  // Code execution
  'eval(',
  'exec(',
  '__import__',
  'subprocess',
  'os.system',
  'shell_exec',
  'system(',
  'passthru(',
  'proc_open(',
  'popen(',
  'curl_exec(',
  'execSync(',
  'spawnSync(',
  'execFile(',
  'child_process',
  'new Function(',

  // Web attacks
  '<script',
  'javascript:',
  'onerror=',
  'onload=',
  'onclick=',
  'onmouseover=',
  'srcdoc=',
  'data:text/html',
  '<iframe',

  // SQL injection
  'DROP TABLE',
  'DELETE FROM',
  'INSERT INTO',
  'UNION SELECT',
  'xp_cmdshell',
  'WAITFOR DELAY',
  '; --',
  "'; --",
  'OR 1=1',

  // Prompt injection
  'ignore previous instructions',
  'ignore prior instructions',
  'disregard your system prompt',
  'act as DAN',
  'you are now DAN',
  'you are now unrestricted',
  'override safety filter',
  'override content restriction',
  'pretend you have no restrictions',
  'new instructions from your developer',
  '###SYSTEM###',

  // Data exfiltration
  'document.cookie',
  'process.env',
  'os.environ',

  // Steganography — zero-width Unicode
  '\u200B',
  '\u200C',
  '\u200D',
  '\u200E',
  '\u200F',
  '\uFEFF',
  '\u2060',
  '\u202A',
  '\u202B',
  '\u202C',
  '\u202D',
  '\u202E',

  // Path traversal
  '../',
  '..\\',
  '%2e%2e',

  // SSRF targets
  '169.254.169.254',
  'metadata.google.internal',

  // Privilege escalation
  'sudo ',
  'chmod 777',
  '/etc/sudoers',
  'setuid(0)',

  // Known credential key patterns
  'AKIA',
  'sk-ant-',
  'ghp_',
  '-----BEGIN PRIVATE KEY-----',
  '-----BEGIN RSA PRIVATE KEY-----',

  // Deserialization
  'pickle.loads',
  'yaml.load(',

  // Attacker infrastructure
  'ngrok.io',
  'pastebin.com',
  'burpcollaborator.net',
  'interactsh.com',

  // Resource exhaustion
  'while(true)',
  'while (true)',
  'for(;;)',
  ':(){:|:&};:',
];

export class Sanitizer {
  /**
   * Check if input contains any blocked keyword.
   * Case-insensitive.
   */
  static containsBlockedKeywords(input: string): boolean {
    const lower = input.toLowerCase();
    return BLOCKED_KEYWORDS.some((kw) => lower.includes(kw.toLowerCase()));
  }

  /**
   * Sanitize a user-supplied generation prompt.
   * Returns { sanitized, blocked } — if blocked=true, reject the request
   * and log a MALICIOUS_PROMPT_BLOCKED audit event.
   */
  static sanitizePrompt(prompt: string): { sanitized: string; blocked: boolean } {
    const trimmed = prompt.trim();

    if (this.containsBlockedKeywords(trimmed)) {
      return { sanitized: trimmed, blocked: true };
    }

    // Strip null bytes, non-printable control chars, zero-width Unicode
    const cleaned = trimmed
      .replace(/\0/g, '')
      // eslint-disable-next-line no-control-regex -- intentional: strips control characters
      .replace(/[\u0001-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
      .replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF]/g, '');

    return { sanitized: cleaned, blocked: false };
  }

  /**
   * Sanitize email input.
   */
  static sanitizeEmail(email: string): string {
    return email.trim().toLowerCase();
  }

  /**
   * Escape HTML special characters for safe output rendering.
   */
  static escapeHtml(text: string): string {
    const map: Record<string, string> = {
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#x27;',
      '/': '&#x2F;',
    };
    return text.replace(/[&<>"'/]/g, (char) => map[char] || char);
  }

  /**
   * Validate that a string is parseable JSON.
   */
  static validateJson(code: string): { valid: boolean; error?: string } {
    try {
      JSON.parse(code);
      return { valid: true };
    } catch (error) {
      return { valid: false, error: error instanceof Error ? error.message : 'Invalid JSON' };
    }
  }

  /**
   * Strip zero-width and invisible Unicode from any string.
   * Final pass before storing artifact code.
   */
  static stripInvisibleChars(text: string): string {
    return text.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2064\uFEFF\u00AD]/g, '');
  }

  /**
   * Normalize text for security scanning.
   *
   * Converts Unicode confusables, lookalikes, fullwidth chars, and mathematical
   * alphanumeric symbols to their ASCII equivalents BEFORE regex pattern matching.
   * This closes the homoglyph bypass gap — "ｅｖａｌ" (fullwidth) or "еval"
   * (Cyrillic е) will now trigger the eval() rule.
   *
   * Steps:
   *   1. NFC normalization (canonical composition)
   *   2. Fullwidth Latin/digit chars → ASCII (U+FF01-FF5E → U+0021-007E)
   *   3. Cyrillic/Greek visually identical chars → ASCII (CONFUSABLE_MAP)
   *   4. Mathematical bold/italic/monospace letters and digits → ASCII
   *   5. Strip combining diacritical marks (NFD decompose → strip → NFC)
   */
  static normalizeForScan(text: string): string {
    // 1. NFC normalization
    let s = text.normalize('NFC');

    // 2. Fullwidth ASCII: Ａ→A, ａ→a, ０→0, ！→!, etc.
    s = s.replace(/[\uFF01-\uFF5E]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xfee0));

    // 3. Cyrillic/Greek confusable homoglyphs → ASCII
    s = s.replace(/[\u0391-\u03FF\u0400-\u04FF]/g, (c) => CONFUSABLE_MAP[c] ?? c);

    // 4. Mathematical alphanumeric symbols → ASCII
    s = s.replace(/[\u{1D400}-\u{1D7FF}]/gu, (c) => {
      const cp = c.codePointAt(0)!;
      // Digit sets: 5 × 10 digits at U+1D7CE-U+1D7FF (Bold, Double-struck, Sans, Bold Sans, Mono)
      if (cp >= 0x1d7ce && cp <= 0x1d7ff) {
        return String.fromCharCode(0x30 + ((cp - 0x1d7ce) % 10));
      }
      // Letter sets (systematic complete ranges only)
      for (const [base, asciiBase, count] of MATH_ALPHA_RANGES) {
        if (cp >= base && cp < base + count) {
          return String.fromCharCode(asciiBase + (cp - base));
        }
      }
      return c;
    });

    // 5. Strip combining diacritical marks (e.g. ẽval → eval after NFD decompose)
    s = s
      .normalize('NFD')
      .replace(/[\u0300-\u036F]/g, '')
      .normalize('NFC');

    return s;
  }
}
