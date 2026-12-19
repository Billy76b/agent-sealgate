import dotenv from 'dotenv';

// Load environment variables first
dotenv.config();

// Initialize Sentry before importing anything else
import { initializeSentry, Sentry } from './config/sentry';
initializeSentry();

import app from './app';
import { prisma } from './config/database';
import { closeRedis } from './config/redis';
import { getBotGate } from './middleware/botGate';
import { checkDeployment } from './config/deploymentCheck';

const deployment = checkDeployment();
for (const w of deployment.warnings) console.warn(`Warning: ${w}`);
if (deployment.errors.length) {
  for (const e of deployment.errors) console.error(`Refusing to start: ${e}`);
  process.exit(1);
}

const PORT = process.env.PORT || 3000;

// Start server
const server = app.listen(PORT, () => {
  console.warn(`Server running on port ${PORT}`);
  console.warn(`Environment: ${process.env.NODE_ENV || 'development'}`);
  if (process.env.NODE_ENV !== 'production') {
    console.warn(`Health check: http://localhost:${PORT}/health`);
  }
  // Load the bot gate now, so its daily IP-list refresh starts with the server
  getBotGate();
});

// Graceful shutdown
const gracefulShutdown = async (signal: string) => {
  console.warn(`\n${signal} received, shutting down gracefully...`);

  server.close(async () => {
    console.warn('HTTP server closed');

    try {
      await prisma.$disconnect();
      console.warn('Database connection closed');

      await closeRedis();

      process.exit(0);
    } catch (err) {
      console.error('Error during shutdown:', err);
      process.exit(1);
    }
  });

  // Force shutdown after 10 seconds
  setTimeout(() => {
    console.error('Forced shutdown after timeout');
    process.exit(1);
  }, 10000);
};

process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));

// Unhandled errors
process.on('unhandledRejection', (reason, promise) => {
  console.error('Unhandled Rejection at:', promise, 'reason:', reason);
  Sentry.captureException(reason);
  void gracefulShutdown('unhandledRejection');
});

process.on('uncaughtException', (error) => {
  console.error('Uncaught Exception:', error);
  Sentry.captureException(error);
  void gracefulShutdown('uncaughtException');
});
