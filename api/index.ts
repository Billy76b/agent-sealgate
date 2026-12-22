import dotenv from 'dotenv';
dotenv.config();

// Initialize Sentry before importing app
import { initializeSentry } from '../src/config/sentry';
initializeSentry();

import app from '../src/app';
import { checkDeployment } from '../src/config/deploymentCheck';

// Same settings check the standalone server runs at start. A setting that
// would weaken the protections stops the function instead of serving.
const deployment = checkDeployment();
for (const w of deployment.warnings) console.warn(`Warning: ${w}`);
if (deployment.errors.length) {
  for (const e of deployment.errors) console.error(`Refusing to start: ${e}`);
  throw new Error(`Refusing to start: ${deployment.errors.join(' ')}`);
}

// Vercel serverless handler — no app.listen() needed
export default app;
