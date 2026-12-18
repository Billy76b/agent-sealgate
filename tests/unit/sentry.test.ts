// Sentry setup with the SDK mocked: it stays off without a DSN and strips
// secrets from events when on.

const init = jest.fn();
jest.mock('@sentry/node', () => ({ init: (...a: unknown[]) => init(...a) }));

import { initializeSentry } from '../../src/config/sentry';

const saved = { dsn: process.env.SENTRY_DSN, env: process.env.NODE_ENV };

beforeEach(() => {
  init.mockReset();
  jest.spyOn(console, 'warn').mockImplementation(() => undefined);
});

afterEach(() => {
  (console.warn as jest.Mock).mockRestore();
  if (saved.dsn === undefined) delete process.env.SENTRY_DSN;
  else process.env.SENTRY_DSN = saved.dsn;
  process.env.NODE_ENV = saved.env;
});

describe('initializeSentry', () => {
  it('does nothing without a DSN', () => {
    delete process.env.SENTRY_DSN;
    initializeSentry();
    expect(init).not.toHaveBeenCalled();
  });

  it('starts with a DSN and samples less in production', () => {
    process.env.SENTRY_DSN = 'https://public@sentry.example/1';
    process.env.NODE_ENV = 'production';
    initializeSentry();
    expect(init.mock.calls[0][0]).toMatchObject({
      environment: 'production',
      tracesSampleRate: 0.1,
    });
    process.env.NODE_ENV = '';
    initializeSentry();
    expect(init.mock.calls[1][0]).toMatchObject({
      environment: 'development',
      tracesSampleRate: 1.0,
    });
  });

  it('removes keys and passwords before sending', () => {
    process.env.SENTRY_DSN = 'https://public@sentry.example/1';
    initializeSentry();
    const { beforeSend } = init.mock.calls[0][0];
    const event = {
      request: {
        headers: { 'x-api-key': 'k', authorization: 'Bearer t', accept: 'json' },
        data: { password: 'p', apiKey: 'k', other: 1 },
      },
    };
    const out = beforeSend(event, {});
    expect(out.request.headers).toEqual({ accept: 'json' });
    expect(out.request.data).toEqual({ password: '[REDACTED]', apiKey: '[REDACTED]', other: 1 });
    expect(beforeSend({}, {})).toEqual({});
    expect(beforeSend({ request: { data: 'text' } }, {})).toEqual({ request: { data: 'text' } });
    expect(beforeSend({ request: { data: { other: 1 } } }, {})).toEqual({
      request: { data: { other: 1 } },
    });
  });
});
