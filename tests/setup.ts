/**
 * Global test setup
 * Runs before all tests
 */

// Set test environment
process.env.NODE_ENV = 'test';
// Integration tests use two local databases: the control plane and one shared tenant DB.
process.env.DATABASE_URL =
  process.env.DATABASE_URL_TEST || 'postgresql://test:test@localhost:5432/sealgate_test';
process.env.TENANT_DATABASE_URL =
  process.env.TENANT_DATABASE_URL_TEST ||
  'postgresql://test:test@localhost:5432/sealgate_tenant_test';
process.env.REDIS_URL = process.env.REDIS_URL_TEST || 'redis://localhost:6379/1';
process.env.ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY_TEST || 'sk-ant-test-key';
process.env.BCRYPT_ROUNDS = '4'; // Lower rounds for faster tests
process.env.DAILY_OPERATION_LIMIT = '5';
// supertest sends no browser User-Agent, so most suites run with the bot gate
// off. The bot gate suites switch it to strict themselves.
process.env.BOT_GATE_MODE = 'off';
// Suites create many users from one address; the per-address limits have their own tests.
process.env.PUBLIC_RATE_LIMIT = '0';
process.env.AUTH_RATE_LIMIT = '0';

// The gate log writes to the database; its own suites turn it on.
process.env.GATE_LOG_DAYS = '0';

// Increase timeout for integration tests
jest.setTimeout(10000);

// Mock console.warn and console.error to reduce noise in tests
global.console = {
  ...console,
  warn: jest.fn(),
  error: jest.fn(),
};
