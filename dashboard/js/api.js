/**
 * Calls to this server's /api/dashboard. The session is an httpOnly cookie the
 * browser sends by itself; no token is ever visible here.
 */
export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

async function call(method, path, body) {
  let res;
  try {
    res = await fetch(`/api/dashboard${path}`, {
      method,
      credentials: 'same-origin',
      headers: method === 'GET' ? {} : { 'Content-Type': 'application/json' },
      body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
    });
  } catch {
    throw new ApiError(0, 'The server could not be reached. Check your connection and try again.');
  }
  const json = await res.json().catch(() => null);
  if (!res.ok || !json?.success) {
    const message = json?.error?.message;
    throw new ApiError(res.status, typeof message === 'string' ? message : `Error ${res.status}`);
  }
  return json.data;
}

const id = encodeURIComponent;
const query = (params) => {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v));
  return q.size ? `?${q}` : '';
};

export const api = {
  session: () => call('GET', '/session'),
  signIn: (email, password) => call('POST', '/session', { email, password }),
  signOut: () => call('DELETE', '/session'),
  signOutEverywhere: () => call('DELETE', '/sessions'),
  agents: () => call('GET', '/agents'),
  gate: ({ range, outcome, after }) => call('GET', `/gate${query({ range, outcome, after })}`),
  activity: ({ after } = {}) => call('GET', `/activity${query({ after })}`),
  revokeAgent: (agentId, body) => call('POST', `/agents/${id(agentId)}/revoke`, body),
  rotateAgentKey: (agentId, body) => call('POST', `/agents/${id(agentId)}/keys`, body),
  revokeAgentKey: (agentId, keyid, body) =>
    call('POST', `/agents/${id(agentId)}/keys/${id(keyid)}/revoke`, body),
  sites: () => call('GET', '/sites'),
  addSite: (body) => call('POST', '/sites', body),
  removeSite: (siteId, body) => call('DELETE', `/sites/${id(siteId)}`, body),
  replaceApiKey: (body) => call('POST', '/api-key', body),
};
