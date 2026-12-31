import { h, icon } from './dom.js';
import { sealMark } from './seal.js';
import * as v from './views.js';
import {
  field,
  addSiteDialog,
  removeSiteDialog,
  replaceApiKeyDialog,
  revokeAgentDialog,
  revokeKeyDialog,
  signOutEverywhereDialog,
  swapKeyDialog,
} from './dialogs.js';

const PAGES = [
  ['overview', 'Overview'],
  ['agents', 'Agents'],
  ['gate', 'Gate'],
  ['sites', 'Sites'],
  ['activity', 'Activity'],
  ['account', 'Account'],
];

const route = () => {
  const hash = location.hash.slice(1);
  if (/^agent-[0-9a-f]{24}$/.test(hash)) return { page: 'agent', id: `agt_${hash.slice(6)}` };
  return { page: PAGES.some(([p]) => p === hash) ? hash : 'overview' };
};

/**
 * @param {object} options
 * @param {HTMLElement} options.root
 * @param {object} options.api  the calls in api.js, or a stand-in with the same names
 * @param {string} [options.banner]  a line shown above every page
 */
export async function startDashboard({ root, api, banner }) {
  let account = null;
  let range = '7d';
  let outcome;
  let turn = 0;

  const top = () => banner && h('p', { class: 'banner', role: 'note' }, banner);

  // ── Signed out ──
  function signInPage(message) {
    turn++;
    account = null;
    document.querySelectorAll('dialog').forEach((d) => d.close());
    const email = field('Email', {
      type: 'email',
      name: 'email',
      autocomplete: 'username',
      inputmode: 'email',
      maxlength: 254,
    });
    const password = field('Password', {
      type: 'password',
      name: 'password',
      autocomplete: 'current-password',
    });
    const error = h('p', { class: 'error', role: 'alert' }, message);
    const go = h('button', { type: 'submit', class: 'primary' }, 'Sign in');
    root.replaceChildren(
      ...[top()].filter(Boolean),
      h(
        'main',
        { class: 'signin' },
        h('div', { class: 'signin-mark' }, sealMark('5ea19a7e'.repeat(8), { size: 132 })),
        h(
          'form',
          {
            // POST, so a password can never end up in the address bar
            method: 'post',
            onsubmit: async (e) => {
              e.preventDefault();
              go.disabled = true;
              error.textContent = '';
              try {
                account = await api.signIn(email.input.value, password.input.value);
                password.input.value = '';
                render();
              } catch (err) {
                error.textContent =
                  err.status === 401
                    ? 'That email and password don’t match an account.'
                    : err.message;
                go.disabled = false;
                password.input.select();
              }
            },
          },
          h('h1', null, 'Agent Sealgate'),
          h('p', null, 'Sign in to see your agents, their seals and what the gate let through.'),
          email.row,
          password.row,
          error,
          go
        )
      )
    );
    (message ? password.input : email.input).focus();
  }

  // ── Signed in ──
  const main = h('main', { id: 'main', tabindex: '-1' });
  const nav = h(
    'nav',
    { 'aria-label': 'Pages' },
    PAGES.map(([p, text]) =>
      h('a', { href: `#${p}`, 'data-page': p }, icon(p), h('span', null, text))
    )
  );

  /** Run an API call; a 401 anywhere means the session is over. */
  const guard = async (work) => {
    try {
      return await work();
    } catch (err) {
      if (err.status === 401) signInPage('You were signed out. Sign in again to continue.');
      throw err;
    }
  };
  // Dialogs show the message themselves; the session check still applies
  const guarded = new Proxy(api, {
    get:
      (t, k) =>
      (...args) =>
        guard(() => t[k](...args)),
  });

  const act = async (dialog) => {
    if (await dialog) await render();
  };
  const on = {
    range: (r) => {
      range = r;
      render();
    },
    outcome: (o) => {
      outcome = o || undefined;
      render();
    },
    swapKey: (a) => act(swapKeyDialog(a, guarded)),
    revokeAgent: (a) => act(revokeAgentDialog(a, guarded)),
    revokeKey: (a, k) => act(revokeKeyDialog(a, k, guarded)),
    addSite: () => act(addSiteDialog(guarded)),
    removeSite: (site) => act(removeSiteDialog(site, guarded)),
    replaceApiKey: () =>
      act(
        replaceApiKeyDialog(guarded).then((made) => {
          if (made) account.user.apiKeyPrefix = made.apiKeyPrefix;
          return made;
        })
      ),
    signOut: async () => {
      await api.signOut().catch(() => {});
      signInPage();
    },
    signOutEverywhere: async () => {
      if (await signOutEverywhereDialog(guarded)) signInPage();
    },
  };

  const load = {
    overview: async () => {
      const [agents, gate, activity] = await Promise.all([
        api.agents(),
        api.gate({ range }),
        api.activity(),
      ]);
      return v.overview({ agents, gate, activity, range }, on);
    },
    agents: async () => v.agentsView({ agents: await api.agents() }),
    agent: async (id) => v.agentView({ agent: (await api.agents()).find((a) => a.id === id) }, on),
    gate: async () => {
      const gate = await api.gate({ range, outcome });
      return more(
        gate,
        (after) => api.gate({ range, outcome, after }),
        (moreGate) => v.gateView({ gate, range, outcome, account }, { ...on, moreGate })
      );
    },
    activity: async () => {
      const activity = await api.activity();
      return more(
        activity,
        (after) => api.activity({ after }),
        (moreActivity) => v.activityView({ activity }, { ...on, moreActivity })
      );
    },
    sites: async () => v.sitesView(await api.sites(), on),
    account: async () => v.accountView({ account }, on),
  };

  /** Add "Show more" to a list page: fetch the next rows and draw the page again. */
  function more(list, next, draw) {
    const showMore = async (e) => {
      e.target.disabled = true;
      const mine = turn;
      try {
        const page = await guard(() => next(list.entries.at(-1).id));
        list.entries.push(...page.entries);
        list.more = page.more;
        if (mine === turn) show(draw(showMore));
      } catch {
        e.target.disabled = false;
      }
    };
    return draw(showMore);
  }

  let updated;
  const show = (content) =>
    main.replaceChildren(
      ...[content].flat(Infinity).filter(Boolean),
      h(
        'div',
        { class: 'wrap' },
        v.loadedNote(updated, () => render())
      )
    );

  async function render({ moved } = {}) {
    if (!account) return;
    const mine = ++turn;
    const { page, id } = route();
    if (!main.isConnected) {
      root.replaceChildren(
        ...[top()].filter(Boolean),
        h(
          'a',
          {
            class: 'skip',
            href: '#main',
            onclick: (e) => {
              e.preventDefault();
              main.focus();
            },
          },
          'Skip to the page'
        ),
        h(
          'header',
          null,
          h(
            'div',
            { class: 'wrap' },
            h('a', { class: 'brand', href: '#overview' }, 'Agent Sealgate'),
            nav
          )
        ),
        main
      );
    }
    for (const a of nav.children) {
      if (a.dataset.page === page || (page === 'agent' && a.dataset.page === 'agents'))
        a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    main.setAttribute('aria-busy', 'true');
    try {
      const content = await guard(() => load[page](id));
      if (mine !== turn) return;
      updated = Date.now();
      show(content);
    } catch (err) {
      if (mine !== turn) return;
      main.replaceChildren(
        h(
          'section',
          { class: 'wrap' },
          h('h1', null, 'This page didn’t load'),
          h('p', null, err.message),
          h('button', { type: 'button', class: 'primary', onclick: () => render() }, 'Try again')
        )
      );
    }
    main.removeAttribute('aria-busy');
    if (moved) {
      scrollTo(0, 0);
      main.focus({ preventScroll: true });
    }
  }

  addEventListener('hashchange', () => render({ moved: true }));
  document.addEventListener('visibilitychange', () => {
    // Coming back to the tab: show what is true now, unless a dialog is open
    if (
      !document.hidden &&
      account &&
      Date.now() - updated > 60_000 &&
      !document.querySelector('dialog')
    )
      render();
  });

  try {
    account = await api.session();
  } catch (err) {
    return signInPage(err.status === 401 ? undefined : err.message);
  }
  return render();
}
