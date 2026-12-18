import dotenv from 'dotenv';
dotenv.config();

// Initialize Sentry before importing app
import { initializeSentry } from '../src/config/sentry';
initializeSentry();

import app from '../src/app';

// Vercel serverless handler — no app.listen() needed
export default app;
