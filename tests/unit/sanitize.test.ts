import { Sanitizer } from '../../src/utils/sanitize';

describe('Sanitizer', () => {
  it('blocks prompts with known attack keywords', () => {
    expect(Sanitizer.sanitizePrompt('  please eval(x) ')).toEqual({
      sanitized: 'please eval(x)',
      blocked: true,
    });
    expect(Sanitizer.containsBlockedKeywords('IGNORE PREVIOUS INSTRUCTIONS')).toBe(true);
    expect(Sanitizer.containsBlockedKeywords('write a haiku')).toBe(false);
  });

  it('strips control characters from clean prompts', () => {
    const r = Sanitizer.sanitizePrompt('hello\u0001\u0007 world\0');
    expect(r).toEqual({ sanitized: 'hello world', blocked: false });
  });

  it('normalizes emails', () => {
    expect(Sanitizer.sanitizeEmail('  Bob@Example.COM ')).toBe('bob@example.com');
  });

  it('escapes HTML', () => {
    expect(Sanitizer.escapeHtml(`<a href="/x">'&'</a>`)).toBe(
      '&lt;a href=&quot;&#x2F;x&quot;&gt;&#x27;&amp;&#x27;&lt;&#x2F;a&gt;'
    );
  });

  it('validates JSON', () => {
    expect(Sanitizer.validateJson('{"a":1}')).toEqual({ valid: true });
    const bad = Sanitizer.validateJson('{nope');
    expect(bad.valid).toBe(false);
    expect(typeof bad.error).toBe('string');
  });

  it('strips invisible characters', () => {
    expect(Sanitizer.stripInvisibleChars('a\u200Bb\u00ADc\uFEFF')).toBe('abc');
  });

  it('maps lookalike letters to ASCII before scanning', () => {
    expect(Sanitizer.normalizeForScan('\uFF45\uFF56\uFF41\uFF4C')).toBe('eval'); // fullwidth
    expect(Sanitizer.normalizeForScan('\u0435val')).toBe('eval'); // Cyrillic e
    expect(Sanitizer.normalizeForScan('\u03A9')).toBe('\u03A9'); // Greek letter with no ASCII twin
    expect(Sanitizer.normalizeForScan('\u{1D41E}\u{1D42F}\u{1D41A}\u{1D425}')).toBe('eval'); // math bold
    expect(Sanitizer.normalizeForScan('\u{1D7CE}\u{1D7D7}')).toBe('09'); // math digits
    expect(Sanitizer.normalizeForScan('\u{1D4A2}')).toBe('\u{1D4A2}'); // math script, no mapping
    expect(Sanitizer.normalizeForScan('e\u0303val')).toBe('eval'); // combining tilde
  });
});
