/**
 * The gate a site installs in front of its own routes (Node servers).
 *
 * It judges requests that carry an agent signature, and, with requireAgent,
 * refuses the ones that carry none. It does not try to recognise unsigned bots.
 * It starts in watch mode: everything is let through and only recorded.
 */
'use strict';

const { verifyAgentRequest, createMemoryNonceStore } = require('./agent');

const FLUSH_MS = 5000;
const MAX_BATCH = 50;

/**
 * @param {Object} options
 * @param {string} options.origin - your site's public address, such as https://shop.example
 * @param {string} [options.apiUrl] - the Agent Sealgate server you trust
 * @param {Array} [options.agents] - or agent records you saved yourself
 * @param {'watch'|'enforce'} [options.mode='watch']
 * @param {boolean} [options.requireAgent=false] - refuse requests with no agent signature
 * @param {string[]} [options.allowedDomains] - signed agents must have proved one of these
 * @param {number} [options.cacheSeconds=60]
 * @param {Object} [options.nonceStore] - share one between instances to stop replays
 * @param {{key: string, url?: string}} [options.report] - send decisions to your dashboard
 * @param {function(Object)} [options.onDecision]
 */
function createGate(options = {}) {
  const origin = new URL(options.origin).origin; // never the request's Host header
  const mode = options.mode || 'watch';
  if (mode !== 'watch' && mode !== 'enforce') throw new Error('mode must be watch or enforce');
  if (!options.apiUrl && !options.agents) throw new Error('apiUrl or agents is required');
  const nonceStore = options.nonceStore || createMemoryNonceStore();
  const reporter = options.report && createReporter(options.report, options.apiUrl);

  async function judge(request) {
    const signed = Boolean(header(request.headers, 'signature-input'));
    if (!signed) {
      return options.requireAgent
        ? { signed, ok: false, reason: 'A signed agent identity is required' }
        : { signed, ok: true, reason: 'Not signed' };
    }
    if (request.bodyMissing) {
      return { signed, ok: false, reason: 'The gate was not given the request body' };
    }
    const result = await verifyAgentRequest(request, {
      agents: options.agents,
      apiUrl: options.apiUrl,
      cacheSeconds: options.cacheSeconds ?? 60,
      allowedDomains: options.allowedDomains,
      nonceStore,
    });
    return {
      signed,
      ok: result.valid,
      reason: result.valid ? 'Valid agent signature' : result.error,
      agent: result.agent,
    };
  }

  /**
   * @param {{method: string, path: string, headers: Object, body?: Buffer|string, bodyMissing?: boolean}} req
   *   path is the path and query, such as /api/items?page=2
   */
  async function check(req) {
    const url = origin + (req.path.startsWith('/') ? req.path : `/${req.path}`);
    const verdict = await judge({ ...req, url });
    const decision = {
      allow: verdict.ok || mode === 'watch',
      outcome: verdict.ok ? 'PASSED' : mode === 'watch' ? 'WOULD_REFUSE' : 'REFUSED',
      signed: verdict.signed,
      reason: verdict.reason,
      agent: verdict.agent,
      method: req.method,
      path: new URL(url).pathname,
    };
    // Visits by people are nobody's business: report agents and refusals only
    if (verdict.signed || !verdict.ok) {
      if (options.onDecision) options.onDecision(decision);
      if (reporter) reporter.add(decision);
    }
    return decision;
  }

  /** Express middleware. For signed requests with a body, set req.rawBody. */
  function express() {
    return async (req, res, next) => {
      try {
        const hasBody =
          Number(req.headers['content-length'] || 0) > 0 ||
          Boolean(req.headers['transfer-encoding']);
        const decision = await check({
          method: req.method,
          path: req.originalUrl || req.url,
          headers: req.headers,
          body: req.rawBody,
          bodyMissing: hasBody && !req.rawBody,
        });
        req.sealgate = decision;
        if (decision.allow) return next();
        res.statusCode = 403;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: decision.reason }));
      } catch (err) {
        next(err);
      }
    };
  }

  return { check, express, flush: () => (reporter ? reporter.flush() : Promise.resolve()) };
}

function header(headers, name) {
  if (!headers) return undefined;
  if (typeof headers.get === 'function') return headers.get(name) ?? undefined;
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name);
  return key && headers[key];
}

/** Batches decisions to the dashboard. Losing a report never affects a request. */
function createReporter({ key, url }, apiUrl) {
  const target = url || (apiUrl && `${String(apiUrl).replace(/\/+$/, '')}/api/sites/report`);
  if (!key || !target) throw new Error('report needs a key, and a url or apiUrl');
  let queue = [];
  let timer = null;

  async function flush() {
    clearTimeout(timer);
    timer = null;
    const visits = queue.splice(0, MAX_BATCH);
    if (!visits.length) return;
    try {
      await fetch(target, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Site-Key': key },
        body: JSON.stringify({ visits }),
        redirect: 'error',
      });
    } catch {
      // dropped: the dashboard is a view, not the gate
    }
  }

  return {
    add(decision) {
      if (queue.length >= 500) return;
      queue.push({
        at: new Date().toISOString(),
        outcome: decision.outcome,
        reason: decision.reason,
        method: decision.method,
        path: decision.path,
        agentId: decision.agent && decision.agent.id,
      });
      if (queue.length >= MAX_BATCH) flush();
      else if (!timer) {
        timer = setTimeout(flush, FLUSH_MS);
        if (timer.unref) timer.unref();
      }
    },
    flush,
  };
}

module.exports = { createGate };
