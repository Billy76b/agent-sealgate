import * as Sentry from '@sentry/node';

/**
 * Initialize Sentry for error tracking and performance monitoring
 */
export function initializeSentry() {
  if (!process.env.SENTRY_DSN) {
    console.warn('⚠️  SENTRY_DSN not configured. Error tracking disabled.');
    return;
  }

  Sentry.init({
    dsn: process.env.SENTRY_DSN,
    environment: process.env.NODE_ENV || 'development',
    // Performance Monitoring
    tracesSampleRate: process.env.NODE_ENV === 'production' ? 0.1 : 1.0,
    // Release tracking
    release: process.env.npm_package_version,
    beforeSend(event, _hint) {
      // Filter sensitive data
      if (event.request) {
        // Remove API keys from headers
        if (event.request.headers) {
          delete event.request.headers['x-api-key'];
          delete event.request.headers['authorization'];
        }
        // Remove sensitive data from request body
        if (event.request.data && typeof event.request.data === 'object') {
          const data = event.request.data as Record<string, unknown>;
          if (data.password) data.password = '[REDACTED]';
          if (data.apiKey) data.apiKey = '[REDACTED]';
        }
      }
      return event;
    },
  });

  console.warn('✅ Sentry initialized');
}

export { Sentry };
