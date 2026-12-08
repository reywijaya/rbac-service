import { cors } from '@elysiajs/cors';

function parseCorsOrigins(): string[] {
  const raw = process.env.CORS_ORIGINS || 'http://localhost:5173,http://localhost:4173,http://localhost:8080,http://127.0.0.1:5173';
  return raw
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);
}

export const corsPlugin = cors({
  origin: parseCorsOrigins(),
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-API-Key'],
  exposeHeaders: ['Retry-After'],
  credentials: true,
  maxAge: 86400,
});
