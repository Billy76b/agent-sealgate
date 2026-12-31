import { h } from './dom.js';
import { makeAgentKey } from './keys.js';

let count = 0;

/** A labelled input. */
export function field(label, attrs, hint) {
  const id = `f${++count}`;
  const input = h('input', { id, required: true, ...attrs, 'aria-describedby': hint && `${id}h` });
  return {
    input,
    row: h(
      'div',
      { class: 'field' },
      h('label', { for: id }, label),
      input,
      hint && h('p', { class: 'hint', id: `${id}h` }, hint)
    ),
  };
}

export const passwordField = () =>
  field(
    'Your password',
    { type: 'password', autocomplete: 'current-password', name: 'password' },
    'Asked again before a change like this.'
  );

/** A secret shown once, with a Copy button. */
export function secretBox(label, value) {
  const id = `f${++count}`;
  const out = h('textarea', {
    id,
    readonly: true,
    rows: 2,
    spellcheck: 'false',
    autocomplete: 'off',
    class: 'secret',
    onfocus: (e) => e.target.select(),
  });
  out.value = value;
  const copy = h(
    'button',
    {
      type: 'button',
      class: 'plain',
      onclick: async () => {
        try {
          await navigator.clipboard.writeText(value);
          copy.textContent = 'Copied';
        } catch {
          out.focus();
          out.select();
          copy.textContent = 'Selected, now copy it';
        }
        setTimeout(() => {
          copy.textContent = 'Copy';
        }, 2500);
      },
    },
    'Copy'
  );
  return h(
    'div',
    { class: 'field' },
    h('div', { class: 'field-head' }, h('label', { for: id }, label), copy),
    out
  );
}

/**
 * Open a dialog holding one form. submit() may throw to show a message and stay
 * open. Resolves to submit()'s result, or undefined when it is cancelled.
 */
export function ask({ title, body, action, danger, submit, cancel = 'Cancel' }) {
  return new Promise((resolve) => {
    let result;
    const error = h('p', { class: 'error', role: 'alert' });
    const go = h('button', { type: 'submit', class: danger ? 'danger' : 'primary' }, action);
    const id = `d${++count}`;
    const dialog = h(
      'dialog',
      {
        'aria-labelledby': id,
        onclose: () => {
          dialog.remove();
          resolve(result);
        },
      },
      h(
        'form',
        {
          method: 'post',
          onsubmit: async (e) => {
            e.preventDefault();
            if (go.disabled) return;
            go.disabled = true;
            error.textContent = '';
            try {
              result = (await submit()) ?? true;
              dialog.close();
            } catch (err) {
              error.textContent = err.message;
              go.disabled = false;
            }
          },
        },
        h('h2', { id }, title),
        body,
        error,
        h(
          'div',
          { class: 'actions' },
          go,
          cancel &&
            h('button', { type: 'button', class: 'plain', onclick: () => dialog.close() }, cancel)
        )
      )
    );
    document.body.append(dialog);
    dialog.showModal();
  });
}

export function revokeAgentDialog(agent, api) {
  const password = passwordField();
  const reason = field('Reason (optional)', {
    type: 'text',
    maxlength: 500,
    required: false,
    autocomplete: 'off',
  });
  return ask({
    title: `Revoke ${agent.name} for good?`,
    body: [
      h(
        'p',
        null,
        'Every request it signs from now on is refused. This can’t be undone: to use it again you register a new agent.'
      ),
      reason.row,
      password.row,
    ],
    action: 'Revoke this agent',
    danger: true,
    cancel: 'Keep it',
    submit: () =>
      api.revokeAgent(agent.id, { reason: reason.input.value, password: password.input.value }),
  });
}

export function revokeKeyDialog(agent, key, api) {
  const password = passwordField();
  return ask({
    title: 'Stop this old key now?',
    body: [
      h(
        'p',
        null,
        `Any copy of ${agent.name} still using the old key is refused at once. Its current key keeps working.`
      ),
      password.row,
    ],
    action: 'Stop the old key',
    danger: true,
    submit: () => api.revokeAgentKey(agent.id, key.keyid, { password: password.input.value }),
  });
}

const OVERLAPS = [
  [86400, 'Keep the old key working for 1 day'],
  [3600, 'Keep the old key working for 1 hour'],
  [604800, 'Keep the old key working for 7 days'],
  [0, 'Stop the old key at once (it may be stolen)'],
];

export async function swapKeyDialog(agent, api, makeKey = makeAgentKey) {
  const overlap = h(
    'select',
    { id: 'overlap' },
    OVERLAPS.map(([v, text]) => h('option', { value: v }, text))
  );
  const made = await ask({
    title: `Give ${agent.name} a new key`,
    body: [
      h(
        'p',
        null,
        'The agent keeps its ID, owner and seal. Your browser makes the new key, and the private half is shown to you once. It is never sent to the server.'
      ),
      h(
        'div',
        { class: 'field' },
        h('label', { for: 'overlap' }, 'What happens to the old key'),
        overlap
      ),
    ],
    action: 'Make the new key',
    submit: async () => ({
      ...(await makeKey(agent.id, agent.sealHash)),
      overlapSeconds: Number(overlap.value),
    }),
  });
  if (!made) return undefined;

  const password = passwordField();
  const saved = h('input', { type: 'checkbox', required: true, id: 'saved' });
  return ask({
    title: 'Save the new key, then switch',
    body: [
      h(
        'p',
        null,
        'Put the private key where the agent reads it, such as a Sensitive variable on your host. Nothing changes until you switch.'
      ),
      secretBox('New private key (secret)', made.privateKey),
      secretBox('New public key', made.publicKey),
      h(
        'p',
        { class: 'hint' },
        'Sites that keep a saved copy of this agent’s public key need the new one too.'
      ),
      h(
        'div',
        { class: 'check' },
        saved,
        h('label', { for: 'saved' }, 'I’ve saved the private key')
      ),
      password.row,
    ],
    action: 'Switch to the new key',
    cancel: 'Throw it away',
    submit: () =>
      api.rotateAgentKey(agent.id, {
        publicKey: made.publicKey,
        proof: made.proof,
        overlapSeconds: made.overlapSeconds,
        password: password.input.value,
      }),
  });
}

export async function replaceApiKeyDialog(api) {
  const password = passwordField();
  const made = await ask({
    title: 'Replace your API key?',
    body: [
      h(
        'p',
        null,
        'The old API key stops at once, so scripts that use it need the new one. Your agents’ own keys don’t change.'
      ),
      password.row,
    ],
    action: 'Replace the API key',
    danger: true,
    submit: () => api.replaceApiKey({ password: password.input.value }),
  });
  if (!made) return undefined;
  await ask({
    title: 'Your new API key',
    body: [
      h('p', null, 'Save it now. The server keeps only a hash, so it can’t show it again.'),
      secretBox('API key (secret)', made.apiKey),
    ],
    action: 'I’ve saved it',
    cancel: null,
    submit: async () => true,
  });
  return made;
}

export const signOutEverywhereDialog = (api) =>
  ask({
    title: 'Sign out everywhere?',
    body: h(
      'p',
      null,
      'This signs out every browser and app using your account, this one included. API keys and agents keep working.'
    ),
    action: 'Sign out everywhere',
    submit: () => api.signOutEverywhere(),
  });

export async function addSiteDialog(api) {
  const name = field('Site name', { type: 'text', maxlength: 100, autocomplete: 'off' });
  const password = passwordField();
  const made = await ask({
    title: 'Add a site',
    body: [
      h('p', null, 'You get a key that lets the site’s gate report visits here.'),
      name.row,
      password.row,
    ],
    action: 'Add the site',
    submit: () => api.addSite({ name: name.input.value, password: password.input.value }),
  });
  if (!made) return undefined;
  await ask({
    title: 'Your site key',
    body: [
      h('p', null, 'Save it now. The server keeps only a hash, so it can’t show it again.'),
      secretBox('Site key (secret)', made.key),
    ],
    action: 'I’ve saved it',
    cancel: null,
    submit: async () => true,
  });
  return made;
}

export function removeSiteDialog(site, api) {
  const password = passwordField();
  return ask({
    title: `Remove ${site.name}?`,
    body: [h('p', null, 'Its key stops working and its history is deleted.'), password.row],
    action: 'Remove the site',
    danger: true,
    submit: async () => {
      await api.removeSite(site.id, { password: password.input.value });
      return true;
    },
  });
}
