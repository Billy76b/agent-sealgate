import { h, icon } from './dom.js';
import { ago, fileType, fmt, short } from './format.js';
import { sealMark } from './seal.js';
import { gateChart } from './chart.js';

const HEALTH = {
  good: ['good', 'In good standing'],
  soon: ['soon', 'Expires soon'],
  refused: ['refused', 'Being refused'],
  revoked: ['refused', 'Revoked'],
};

export const agentHref = (id) => `#agent-${id.replace(/^agt_/, '')}`;

const when = (iso, text = ago(iso)) => h('time', { datetime: iso, title: fmt.full(iso) }, text);

const health = (agent) => {
  const [name, text] = HEALTH[agent.health];
  return h('span', { class: `health is-${agent.health}` }, icon(name), text);
};

const seal = (agent, size) =>
  sealMark(agent.sealHash, {
    size,
    broken: agent.health === 'revoked' || agent.health === 'refused',
  });

// ── Overview ────────────────────────────────────────────────────────────────

export function headline(agents) {
  const live = agents.filter((a) => a.health !== 'revoked');
  if (!live.length) return agents.length ? 'All your agents are revoked' : 'No agents yet';
  const bad = live.filter((a) => a.health === 'refused');
  const soon = live.filter((a) => a.health === 'soon');
  if (bad.length === 1) return `${bad[0].name} is being refused`;
  if (bad.length) return `${bad.length} agents are being refused`;
  if (soon.length === 1) return `${soon[0].name} needs a new seal soon`;
  if (soon.length) return `${soon.length} agents need a new seal soon`;
  return live.length === 1
    ? 'Your agent is in good standing'
    : `All ${live.length} agents are in good standing`;
}

export function overview({ agents, gate, activity, range }, on) {
  const trouble = agents.filter((a) => a.issues.length);
  return [
    h(
      'section',
      { class: 'band' },
      h(
        'div',
        { class: 'wrap' },
        h('h1', null, headline(agents)),
        trouble.map((a) =>
          a.issues.map((i) =>
            h('p', { class: 'issue' }, h('a', { href: agentHref(a.id) }, a.name), ': ', i.message)
          )
        ),
        agents.length
          ? h(
              'ul',
              { class: 'seals' },
              agents.map((a) =>
                h(
                  'li',
                  { class: `is-${a.health}` },
                  h('a', { href: agentHref(a.id) }, seal(a, 92), h('b', null, a.name), health(a))
                )
              )
            )
          : h(
              'p',
              null,
              'Register one with your API key and it shows up here with its seal. The README section “Register an agent” has the steps.'
            ),
        agents.length > 0 &&
          h(
            'p',
            { class: 'band-note' },
            'Each seal is drawn from the agent’s instruction files. If the files change, so does the picture.'
          )
      )
    ),
    h(
      'section',
      { class: 'wrap' },
      h('div', { class: 'head' }, h('h2', null, 'At the gate'), rangePicker(range, on.range)),
      gateSummary(gate, range),
      h('p', null, h('a', { href: '#gate' }, 'See every decision'))
    ),
    h(
      'section',
      { class: 'wrap' },
      h('h2', null, 'Latest changes'),
      activityList(activity.entries.slice(0, 5)),
      h('p', null, h('a', { href: '#activity' }, 'See all activity'))
    ),
  ];
}

// ── Gate ────────────────────────────────────────────────────────────────────

const choice = (label, options, value, pick) =>
  h(
    'div',
    { class: 'choice', role: 'group', 'aria-label': label },
    options.map(([v, text]) =>
      h(
        'button',
        {
          type: 'button',
          'aria-pressed': String(v === value),
          onclick: () => v !== value && pick(v),
        },
        text
      )
    )
  );

const rangePicker = (range, pick) =>
  choice(
    'Time range',
    [
      ['24h', '24 hours'],
      ['7d', '7 days'],
      ['30d', '30 days'],
    ],
    range,
    pick
  );

function gateNotes(gate) {
  const notes = [];
  if (gate.mode === 'monitor')
    notes.push(
      'The gate is in monitor mode: it lets everything in and only marks what it would refuse. Set BOT_GATE_MODE=strict to refuse them.'
    );
  if (gate.mode === 'off')
    notes.push(
      'The gate is off, so nothing is being checked. Set BOT_GATE_MODE=strict to turn it on.'
    );
  if (gate.keptDays === 0)
    notes.push(
      'Gate decisions aren’t being kept. Set GATE_LOG_DAYS to a number of days to keep them.'
    );
  if (gate.server?.replayStore === 'memory')
    notes.push(
      'Used request codes are remembered in memory only. If this server runs as several copies, as on Vercel, set REDIS_URL so a copied request can’t be used twice.'
    );
  return notes.map((n) => h('p', { class: 'notice' }, icon('soon'), h('span', null, n)));
}

function gateSummary(gate, range) {
  const { passed, refused } = gate.totals;
  if (!passed && !refused) {
    return h(
      'div',
      { class: 'empty' },
      h('p', null, h('b', null, 'Nothing recorded in this time.')),
      h(
        'p',
        null,
        'Signed agents, known bots and refusals show up here. Ordinary browser visits aren’t recorded, and sites that check your agents with their own saved copy of the keys don’t report back.'
      )
    );
  }
  return [
    h(
      'dl',
      { class: 'figures' },
      h('div', null, h('dt', null, 'Passed'), h('dd', null, fmt.number(passed))),
      h('div', null, h('dt', null, 'Refused'), h('dd', null, fmt.number(refused)))
    ),
    gateChart(gate, range),
  ];
}

const REASONS = {
  passed: {
    'agent-signature': 'Signed agent, seal intact',
    'ip-range': 'Known bot, from its maker’s addresses',
    'reverse-dns': 'Known bot, confirmed by its hostname',
    allowlisted: 'On your allow list',
  },
  refused: {
    'agent-signature': 'Agent failed its check',
    spoofed: 'Used a known bot’s name from the wrong address',
    unverified: 'Automated, with no proof of who it is',
    detector: 'Refused by an add-on detector',
  },
};
const reasonText = (passed, reason) => REASONS[passed ? 'passed' : 'refused'][reason] ?? reason;

function reasonBars(gate) {
  const most = Math.max(...gate.reasons.map((r) => r.count), 1);
  return h(
    'ul',
    { class: 'bars' },
    gate.reasons.map((r) =>
      h(
        'li',
        null,
        h(
          'span',
          { class: 'bar-label' },
          icon(r.passed ? 'good' : 'refused'),
          h('span', null, reasonText(r.passed, r.reason))
        ),
        h(
          'span',
          { class: 'bar-track' },
          h('i', {
            class: r.passed ? 'passed' : 'refused',
            style: { width: `${(100 * r.count) / most}%` },
          })
        ),
        h('span', { class: 'bar-value' }, fmt.number(r.count))
      )
    )
  );
}

function gateEntry(e) {
  const passed = e.outcome === 'PASSED';
  const agent = e.agentName ?? e.agentId;
  const who = agent
    ? passed
      ? agent
      : `Claimed to be ${agent}`
    : e.bot
      ? passed
        ? e.bot
        : `Claimed to be ${e.bot}`
      : 'Unnamed client';
  const facts = [
    [
      'Decision',
      e.outcome === 'WOULD_REFUSE'
        ? 'Let in, because the gate is in monitor mode'
        : passed
          ? 'Passed'
          : 'Refused',
    ],
    ['Why', e.detail],
    ['Asked for', `${e.method} ${e.path}`.trim()],
    [
      'Checked by',
      e.source === 'VERIFY' ? 'This server, asked by the site above' : 'This server’s own gate',
    ],
    ['Address', e.ipAddress],
    ['Says it is', e.userAgent],
    ['Agent ID', e.agentId],
    ['Last seen', fmt.full(e.lastAt)],
  ];
  return h(
    'li',
    null,
    h(
      'details',
      { class: 'entry' },
      h(
        'summary',
        null,
        h(
          'span',
          { class: `mark ${passed ? 'passed' : 'refused'}` },
          icon(passed ? 'good' : 'refused'),
          h('span', { class: 'sr' }, passed ? 'Passed: ' : 'Refused: ')
        ),
        h(
          'span',
          { class: 'entry-main' },
          h('b', null, who),
          h('span', null, reasonText(passed, e.reason)),
          h('span', { class: 'path' }, e.path)
        ),
        h(
          'span',
          { class: 'entry-side' },
          when(e.lastAt),
          e.count > 1 && h('span', null, `${fmt.number(e.count)} times`)
        )
      ),
      h(
        'dl',
        { class: 'facts' },
        facts
          .filter(([, v]) => v)
          .map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))
      )
    )
  );
}

export function gateView({ gate, range, outcome, account }, on) {
  return [
    h(
      'section',
      { class: 'wrap' },
      h('div', { class: 'head' }, h('h1', null, 'Gate'), rangePicker(range, on.range)),
      gateNotes(gate),
      gate.scope === 'own' &&
        h(
          'details',
          { class: 'scope' },
          h('summary', null, 'Showing your own agents only'),
          h(
            'p',
            null,
            'The full gate log covers every visitor to this server, so only the account that runs it can see it. If that’s you, add this account ID to the server’s DASHBOARD_OPERATOR_IDS setting and restart it:'
          ),
          h('p', null, h('code', null, account.user.id))
        ),
      gateSummary(gate, range)
    ),
    gate.reasons.length > 0 &&
      h('section', { class: 'wrap' }, h('h2', null, 'Why'), reasonBars(gate)),
    (gate.entries.length > 0 || outcome) &&
      h(
        'section',
        { class: 'wrap' },
        h(
          'div',
          { class: 'head' },
          h('h2', null, 'Decisions'),
          choice(
            'Which decisions',
            [
              ['', 'All'],
              ['refused', 'Refused'],
              ['passed', 'Passed'],
            ],
            outcome ?? '',
            on.outcome
          )
        ),
        h(
          'p',
          { class: 'hint' },
          'The same request within an hour is one row. Browser visits aren’t recorded.'
        ),
        gate.entries.length
          ? h('ul', { class: 'entries' }, gate.entries.map(gateEntry))
          : h('p', { class: 'empty' }, `None ${outcome} in this time.`),
        gate.more &&
          h('button', { type: 'button', class: 'plain more', onclick: on.moreGate }, 'Show more')
      ),
  ];
}

// ── Agents ──────────────────────────────────────────────────────────────────

export function agentsView({ agents }) {
  return h(
    'section',
    { class: 'wrap' },
    h('h1', null, 'Agents'),
    agents.length
      ? h(
          'ul',
          { class: 'agents' },
          agents.map((a) =>
            h(
              'li',
              null,
              h(
                'a',
                { href: agentHref(a.id), class: `is-${a.health}` },
                seal(a, 64),
                h(
                  'span',
                  { class: 'agent-main' },
                  h('b', null, a.name),
                  h('span', null, a.owner),
                  health(a)
                ),
                h(
                  'span',
                  { class: 'agent-side' },
                  a.lastPassedAt ? ['Passed here ', when(a.lastPassedAt)] : 'Not seen here yet'
                )
              )
            )
          )
        )
      : h(
          'div',
          { class: 'empty' },
          h('p', null, h('b', null, 'No agents yet.')),
          h(
            'p',
            null,
            'Register one with your API key. The README section “Register an agent” has the steps.'
          )
        )
  );
}

const KEY_STATUS = {
  current: ['good', 'In use'],
  retiring: ['soon', 'Old, still accepted'],
  retired: ['refused', 'Replaced'],
  revoked: ['refused', 'Stopped'],
};

export function agentView({ agent }, on) {
  if (!agent)
    return h(
      'section',
      { class: 'wrap' },
      h('h1', null, 'Agent not found'),
      h('p', null, h('a', { href: '#agents' }, 'Back to your agents'))
    );
  const live = agent.status === 'ACTIVE';
  return [
    h(
      'section',
      { class: `band is-${agent.health}` },
      h(
        'div',
        { class: 'wrap agent-band' },
        seal(agent, 168),
        h(
          'div',
          null,
          h('p', null, h('a', { href: '#agents' }, 'All agents')),
          h('h1', null, agent.name),
          h(
            'p',
            null,
            agent.verifiedDomain
              ? `Owned by ${agent.owner} · verified domain: ${agent.verifiedDomain}`
              : `Owned by ${agent.owner} (name not verified)`
          ),
          h('p', null, health(agent)),
          agent.issues.map((i) => h('p', { class: 'issue' }, i.message)),
          !live &&
            h(
              'p',
              { class: 'issue' },
              `Revoked ${fmt.date(agent.revokedAt)}${agent.revokedReason ? `: ${agent.revokedReason}` : ''}`
            )
        )
      )
    ),
    h(
      'section',
      { class: 'wrap' },
      h(
        'dl',
        { class: 'facts wide' },
        [
          ['Last passed here', agent.lastPassedAt ? when(agent.lastPassedAt) : 'Not seen yet'],
          [
            'Last refused here',
            agent.lastRefusedAt ? when(agent.lastRefusedAt) : 'Never in the log',
          ],
          ['Registered', when(agent.createdAt, fmt.date(agent.createdAt))],
          ['Agent ID', h('code', null, agent.id)],
          ['Seal', h('code', null, agent.sealHash)],
        ].map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))
      )
    ),
    h(
      'section',
      { class: 'wrap' },
      h('h2', null, 'Sealed files'),
      h(
        'ul',
        { class: 'rows' },
        agent.sealedFiles.map((f) => {
          const expired = f.expiresAt && new Date(f.expiresAt) <= new Date();
          return h(
            'li',
            null,
            icon(f.valid ? 'good' : 'refused'),
            h(
              'span',
              { class: 'row-main' },
              h('b', null, fileType(f.type)),
              h('code', { title: f.contentHash }, short(f.contentHash))
            ),
            h(
              'span',
              { class: 'row-side' },
              f.valid
                ? f.expiresAt
                  ? `Good until ${fmt.date(f.expiresAt)}`
                  : 'No end date'
                : expired
                  ? `Expired ${fmt.date(f.expiresAt)}`
                  : 'Revoked'
            )
          );
        })
      )
    ),
    h(
      'section',
      { class: 'wrap' },
      h('h2', null, 'Keys'),
      h(
        'ul',
        { class: 'rows' },
        agent.keys.map((k) => {
          const [name, text] = KEY_STATUS[k.status];
          return h(
            'li',
            null,
            icon(name),
            h(
              'span',
              { class: 'row-main' },
              h('b', null, text),
              h('code', { title: k.keyid }, short(k.keyid))
            ),
            h(
              'span',
              { class: 'row-side' },
              k.status === 'retiring'
                ? ['Stops ', when(k.retiresAt)]
                : ['Added ', fmt.date(k.createdAt)]
            ),
            live &&
              k.status === 'retiring' &&
              h(
                'button',
                { type: 'button', class: 'plain', onclick: () => on.revokeKey(agent, k) },
                'Stop it now'
              )
          );
        })
      )
    ),
    live &&
      h(
        'section',
        { class: 'wrap controls' },
        h('h2', null, 'Change this agent'),
        h(
          'div',
          null,
          h('p', null, 'Swap its key on a schedule, or at once if a copy may have leaked.'),
          h(
            'button',
            { type: 'button', class: 'primary', onclick: () => on.swapKey(agent) },
            'Give it a new key'
          )
        ),
        h(
          'div',
          null,
          h(
            'p',
            null,
            'Revoke it if it’s no longer yours or no longer safe. This can’t be undone.'
          ),
          h(
            'button',
            { type: 'button', class: 'danger-plain', onclick: () => on.revokeAgent(agent) },
            'Revoke this agent'
          )
        )
      ),
  ];
}

// ── Activity ────────────────────────────────────────────────────────────────

const ACTIONS = {
  USER_REGISTER: 'Account created',
  USER_LOGIN: 'Signed in',
  USER_LOGIN_FAILED: 'Failed sign-in on your email',
  USER_LOGOUT: 'Signed out',
  API_KEY_ROTATED: 'API key replaced',
  AGENT_REGISTERED: 'Agent registered',
  AGENT_RESEALED: 'Agent sealed again',
  AGENT_REVOKED: 'Agent revoked',
  AGENT_KEY_ROTATED: 'Agent given a new key',
  AGENT_KEY_REVOKED: 'Old agent key stopped',
  ARTIFACT_GENERATE: 'File generated',
  ARTIFACT_REVIEW: 'File reviewed',
  ARTIFACT_MINT: 'File sealed',
  ARTIFACT_REVOKED: 'Sealed file revoked',
  SECURITY_SCAN_BLOCKED: 'File blocked by the security scan',
  MALICIOUS_PROMPT_BLOCKED: 'Unsafe prompt blocked',
  RATE_LIMIT_EXCEEDED: 'Slowed down for too many requests',
};
// An action this page doesn't know yet still reads as words
const actionText = (a) => ACTIONS[a] ?? a.charAt(0) + a.slice(1).toLowerCase().replaceAll('_', ' ');

function activityList(entries) {
  if (!entries.length) return h('p', { class: 'empty' }, 'Nothing yet.');
  return h(
    'ul',
    { class: 'entries' },
    entries.map((e) => {
      const level =
        e.status !== 'SUCCESS' || e.severity === 'CRITICAL'
          ? 'refused'
          : e.severity === 'WARNING'
            ? 'soon'
            : 'good';
      const facts = [
        ['Address', e.ipAddress],
        ['Browser or app', e.userAgent],
        ['Item', e.resource === 'user' ? null : e.resourceId],
        ['When', fmt.full(e.at)],
      ];
      return h(
        'li',
        null,
        h(
          'details',
          { class: 'entry' },
          h(
            'summary',
            null,
            h('span', { class: `mark is-${level}` }, icon(level)),
            h(
              'span',
              { class: 'entry-main' },
              h('b', null, actionText(e.action)),
              e.agentName && h('span', null, e.agentName)
            ),
            h('span', { class: 'entry-side' }, when(e.at))
          ),
          h(
            'dl',
            { class: 'facts' },
            facts
              .filter(([, v]) => v)
              .map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))
          )
        )
      );
    })
  );
}

export function activityView({ activity }, on) {
  return h(
    'section',
    { class: 'wrap' },
    h('h1', null, 'Activity'),
    h(
      'p',
      { class: 'hint' },
      'What was done on your account, and sign-ins that failed on your email. If something here wasn’t you, sign out everywhere and replace your API key on the Account page.'
    ),
    activityList(activity.entries),
    activity.more &&
      h('button', { type: 'button', class: 'plain more', onclick: on.moreActivity }, 'Show more')
  );
}

// ── Sites ───────────────────────────────────────────────────────────────────

const VISIT = {
  PASSED: ['good', 'Let in'],
  REFUSED: ['refused', 'Refused'],
  WOULD_REFUSE: ['soon', 'Would be refused'],
};

export function sitesView({ sites, visits }, on) {
  const name = (id) => sites.find((s) => s.id === id)?.name;
  return [
    h(
      'section',
      { class: 'wrap' },
      h('h1', null, 'Sites'),
      h(
        'p',
        { class: 'hint' },
        'Sites that run the gate package and report here. Each site says what it saw; visits by people are not sent.'
      ),
      sites.length
        ? h(
            'ul',
            null,
            sites.map((s) =>
              h(
                'li',
                null,
                h('b', null, s.name),
                ' ',
                h(
                  'button',
                  { type: 'button', class: 'link', onclick: () => on.removeSite(s) },
                  'Remove'
                )
              )
            )
          )
        : h('p', null, 'No sites yet.'),
      h('button', { type: 'button', class: 'primary', onclick: on.addSite }, 'Add a site')
    ),
    sites.length > 0 &&
      h(
        'section',
        { class: 'wrap' },
        h('h2', null, 'Latest agent visits'),
        visits.length
          ? h(
              'ul',
              null,
              visits.map((v) => {
                const [mark, word] = VISIT[v.outcome] ?? VISIT.REFUSED;
                const who = v.agentName
                  ? `${v.agentName}${v.agentDomain ? ` (${v.agentDomain})` : ''}`
                  : 'Unidentified';
                return h(
                  'li',
                  null,
                  h('span', { class: `health is-${mark}` }, icon(mark), word),
                  ` ${who} · ${v.method} ${v.path} · ${name(v.siteId)} · ${v.reason} · `,
                  when(v.at)
                );
              })
            )
          : h('p', null, 'Nothing reported yet.')
      ),
  ];
}

// ── Account ─────────────────────────────────────────────────────────────────

export function accountView({ account }, on) {
  const { user } = account;
  return [
    h(
      'section',
      { class: 'wrap' },
      h('h1', null, 'Account'),
      h(
        'dl',
        { class: 'facts wide' },
        [
          ['Email', user.email],
          ['Account ID', h('code', null, user.id)],
          ['API key', h('code', null, `${user.apiKeyPrefix}…`)],
          [
            'Gate log',
            account.operator
              ? 'You see every decision on this server'
              : 'You see decisions about your own agents',
          ],
          [
            'This sign-in ends',
            account.expiresAt
              ? `${fmt.time(account.expiresAt)}, or after an hour without use`
              : null,
          ],
        ]
          .filter(([, v]) => v)
          .map(([k, v]) => h('div', null, h('dt', null, k), h('dd', null, v)))
      )
    ),
    h(
      'section',
      { class: 'wrap controls' },
      h(
        'div',
        null,
        h(
          'p',
          null,
          'Your scripts use the API key to register agents and seal files. Replace it if it may have leaked.'
        ),
        h(
          'button',
          { type: 'button', class: 'danger-plain', onclick: on.replaceApiKey },
          'Replace the API key'
        )
      ),
      h(
        'div',
        null,
        h('p', null, 'Lost a phone, or signed in on a shared computer?'),
        h(
          'button',
          { type: 'button', class: 'plain', onclick: on.signOutEverywhere },
          'Sign out everywhere'
        )
      ),
      h(
        'div',
        null,
        h('button', { type: 'button', class: 'primary', onclick: on.signOut }, 'Sign out')
      )
    ),
  ];
}

export const loadedNote = (at, refresh) =>
  h(
    'p',
    { class: 'updated' },
    `Updated ${fmt.time(at)}. `,
    h('button', { type: 'button', class: 'link', onclick: refresh }, 'Refresh')
  );
