const upsert = jest.fn();
const deleteMany = jest.fn();
jest.mock('../../src/config/controlPlane', () => ({
  controlPrisma: { gateEvent: { upsert, deleteMany } },
}));

import {
  describeTarget,
  GateLog,
  gateLogDays,
  GateLogEntry,
  MANY_OTHERS,
  MAX_ROWS_PER_HOUR,
  MAX_WRITES_PER_MINUTE,
} from '../../src/services/gateLog.service';

const HOUR = 3_600_000;
const T0 = 500_000 * HOUR;
const entry = (over: Partial<GateLogEntry> = {}): GateLogEntry => ({
  source: 'GATE',
  outcome: 'REFUSED',
  reason: 'unverified',
  method: 'GET',
  path: '/',
  ip: '203.0.113.9',
  userAgent: 'curl/8.0',
  ...over,
});

describe('GateLog', () => {
  beforeEach(() => {
    process.env.GATE_LOG_DAYS = '30';
    upsert.mockReset().mockResolvedValue({});
    deleteMany.mockReset().mockResolvedValue({});
  });
  afterAll(() => {
    process.env.GATE_LOG_DAYS = '0';
  });

  it('writes the same request to one row per hour', async () => {
    const log = new GateLog();
    await log.record(entry(), T0);
    await log.record(entry(), T0 + 1000);
    await log.record(entry(), T0 + HOUR);
    const ids = upsert.mock.calls.map(([a]) => a.where.id);
    expect(ids[0]).toBe(ids[1]);
    expect(ids[2]).not.toBe(ids[0]);
    expect(upsert.mock.calls[1][0].update.count).toEqual({ increment: 1 });
  });

  it('cuts long values, drops the query and removes control characters', async () => {
    await new GateLog().record(
      entry({ path: `/${'p'.repeat(500)}?key=secret`, userAgent: `a\u001b[31m${'u'.repeat(900)}` }),
      T0
    );
    const { path, userAgent } = upsert.mock.calls[0][0].create;
    expect(path).toHaveLength(200);
    expect(path).not.toContain('secret');
    expect(userAgent).toHaveLength(300);
    expect(userAgent.startsWith('a [31m')).toBe(true);
  });

  it('folds a flood of different requests into one row', async () => {
    const log = new GateLog();
    const total = MAX_ROWS_PER_HOUR + 500;
    // Spread over the hour, so the write limit doesn't come into it
    for (let i = 0; i < total; i++) await log.record(entry({ path: `/${i}` }), T0 + i * 4000);
    const ids = new Set(upsert.mock.calls.map(([a]) => a.where.id));
    expect(ids.size).toBe(MAX_ROWS_PER_HOUR + 1);
    const folded = upsert.mock.calls.at(-1)![0].create;
    expect(folded).toMatchObject({ path: MANY_OTHERS, ipAddress: null, userAgent: null });
  });

  it('limits writes per minute and keeps the counts for later', async () => {
    const log = new GateLog();
    const total = MAX_WRITES_PER_MINUTE + 80;
    for (let i = 0; i < total; i++) await log.record(entry(), T0 + i);
    expect(upsert).toHaveBeenCalledTimes(MAX_WRITES_PER_MINUTE);
    await log.record(entry(), T0 + 60_000);
    expect(upsert.mock.calls.at(-1)![0].update.count).toEqual({ increment: 81 });
  });

  it('never throws and does not hang when the database is down or slow', async () => {
    upsert.mockRejectedValueOnce(new Error('down'));
    await expect(new GateLog().record(entry(), T0)).resolves.toBeUndefined();
    upsert.mockReturnValueOnce(new Promise(() => undefined));
    const start = Date.now();
    await new GateLog().record(entry(), T0);
    expect(Date.now() - start).toBeLessThan(3000);
  });

  it('deletes old rows once an hour, and records nothing at 0 days', async () => {
    const log = new GateLog();
    await log.record(entry(), T0);
    await log.record(entry(), T0 + 5);
    expect(deleteMany).toHaveBeenCalledTimes(1);
    expect(deleteMany.mock.calls[0][0].where.hour.lt).toEqual(new Date(T0 - 30 * 24 * HOUR));
    process.env.GATE_LOG_DAYS = '0';
    upsert.mockClear();
    await log.record(entry(), T0);
    expect(upsert).not.toHaveBeenCalled();
  });

  it('reads the setting and describes targets safely', () => {
    process.env.GATE_LOG_DAYS = 'x';
    expect(gateLogDays()).toBe(30);
    process.env.GATE_LOG_DAYS = '9999';
    expect(gateLogDays()).toBe(365);
    expect(describeTarget('https://user:pw@a.example/x?y=1#z')).toBe('a.example/x');
    expect(describeTarget('nonsense')).toBe('(not a URL)');
  });
});
