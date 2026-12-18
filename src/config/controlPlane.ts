import { PrismaClient } from '@prisma/client';

declare global {
  // eslint-disable-next-line no-var
  var controlPrisma: PrismaClient | undefined;
}

export const controlPrisma =
  global.controlPrisma ||
  new PrismaClient({
    datasourceUrl: process.env.CONTROL_PLANE_DATABASE_URL || process.env.DATABASE_URL,
    log: process.env.NODE_ENV === 'development' ? ['query', 'error', 'warn'] : ['error'],
  });

if (process.env.NODE_ENV !== 'production') {
  global.controlPrisma = controlPrisma;
}

process.on('beforeExit', async () => {
  await controlPrisma.$disconnect();
});
