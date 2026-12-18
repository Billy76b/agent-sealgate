import cors from 'cors';
import { CorsOptions } from 'cors';

const isProduction = process.env.NODE_ENV === 'production';

if (isProduction && !process.env.CORS_ORIGIN) {
  throw new Error('CORS_ORIGIN environment variable is required in production');
}

// CORS_ORIGIN supports comma-separated values, e.g.:
//   https://example.com,https://preview.example.com
// Set CORS_ALLOW_VERCEL_PREVIEW=true to also allow all *.vercel.app origins (for team previews)
const rawOrigin = process.env.CORS_ORIGIN || 'http://localhost:3000';
const allowedOrigins = rawOrigin.split(',').map((o) => o.trim());
const allowVercelPreview = process.env.CORS_ALLOW_VERCEL_PREVIEW === 'true';

const corsOptions: CorsOptions = {
  origin: (origin, callback) => {
    // Allow server-to-server requests (no origin header)
    if (!origin) return callback(null, true);

    // Allow any *.vercel.app origin when preview mode is on
    if (allowVercelPreview && origin.endsWith('.vercel.app')) {
      return callback(null, true);
    }

    if (allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    callback(new Error(`Origin ${origin} not allowed by CORS`));
  },
  credentials: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key'],
  maxAge: 86400, // 24 hours
};

export const corsMiddleware = cors(corsOptions);
