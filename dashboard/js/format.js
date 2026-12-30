const date = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' });
const dateYear = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium' });
const time = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit' });
const hour = new Intl.DateTimeFormat(undefined, { hour: 'numeric' });
const full = new Intl.DateTimeFormat(undefined, { dateStyle: 'full', timeStyle: 'short' });
const number = new Intl.NumberFormat();

export const fmt = {
  number: (n) => number.format(n),
  date: (d) => dateYear.format(new Date(d)),
  shortDate: (d) => date.format(d),
  time: (d) => time.format(new Date(d)),
  hour: (d) => hour.format(d),
  full: (d) => full.format(new Date(d)),
};

export const plural = (n, one, many = `${one}s`) => `${fmt.number(n)} ${n === 1 ? one : many}`;

/** "5 min ago", "in 3 days", or a date when it is further off. */
export function ago(value, now = Date.now()) {
  const diff = new Date(value).getTime() - now;
  const abs = Math.abs(diff);
  const say = (n, unit) => (diff < 0 ? `${plural(n, unit)} ago` : `in ${plural(n, unit)}`);
  if (abs < 60_000) return diff < 0 ? 'just now' : 'in a moment';
  if (abs < 3_600_000) return say(Math.floor(abs / 60_000), 'minute');
  if (abs < 86_400_000) return say(Math.floor(abs / 3_600_000), 'hour');
  if (abs < 14 * 86_400_000) return say(Math.floor(abs / 86_400_000), 'day');
  return fmt.date(value);
}

/** Ids and hashes: enough of the start and end to tell two apart. */
export const short = (v, n = 8) => (v.length > 2 * n + 1 ? `${v.slice(0, n)}…${v.slice(-n)}` : v);

const TYPES = {
  SLASH_COMMAND: 'Slash command',
  SUB_AGENT: 'Sub-agent',
  MCP_SERVER: 'MCP server config',
  SKILL: 'Skill',
  GPT_INSTRUCTIONS: 'GPT instructions',
  GPT_ACTION: 'GPT action',
  GEMINI_EXTENSION: 'Gemini extension',
  GEMINI_PROMPT: 'Gemini prompt',
  INSTRUCTIONS: 'Instructions',
  RULE: 'Rule',
  OTHER: 'Other file',
};
export const fileType = (t) => TYPES[t] ?? 'Sealed file';
