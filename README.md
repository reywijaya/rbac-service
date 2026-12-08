# rbac-service

Standalone centralized authentication and RBAC authorization microservice built with **Bun**, **ElysiaJS**, **TypeBox**, **Prisma ORM**, and **PostgreSQL 16+**.

## Features

- **Cryptographic Security**: Argon2id (`m=65536, t=3`) password hashing via `Bun.password`, 32-byte random API keys stored as SHA-256 hashes, HS256 JWT access tokens (15m) via `jose`, and rotating 7-day refresh tokens stored hashed in PostgreSQL with reuse detection.
- **Brute-Force Protection**: 5 failed login attempts per IP/identifier within a 15-minute window trigger `429 Too Many Requests` with `Retry-After`.
- **Single-Round-Trip Authz Engine**: `/api/v1/authz/check`, `/api/v1/authz/batch-check`, and `/api/v1/authz/users/:id/permissions` execute relational joins (`users -> user_roles -> roles -> role_permissions -> permissions`) in one DB round-trip.
- **Immutable Audit Trail**: Every administrative mutation writes an entry to `audit_logs` with `actor_id`, `ip_address`, and `before`/`after` metadata diffs.
- **OpenAPI 3.0 Docs**: Interactive Swagger UI available at `/docs`.

## Setup & Commands

```bash
cp .env.example .env
bun install
bunx prisma generate
bunx prisma migrate deploy
bun prisma/seed.ts
bun run dev
```

## API Endpoints

- `GET /health` — Database readiness check
- `GET /docs` — OpenAPI 3.0 Swagger UI
- `POST /api/v1/auth/login`, `/refresh`, `/logout`, `GET /me`
- `GET/POST /api/v1/users`, `GET/PATCH /api/v1/users/:id`, `POST /reset-password`, `PUT /roles`
- `GET/POST /api/v1/roles`, `GET/PATCH/DELETE /api/v1/roles/:id`, `PUT /permissions`
- `GET/POST /api/v1/permissions`, `DELETE /api/v1/permissions/:id`
- `GET/POST /api/v1/services`, `PATCH /api/v1/services/:id`, `POST /rotate-key`
- `POST /api/v1/authz/check`, `POST /api/v1/authz/batch-check`, `GET /api/v1/authz/users/:id/permissions`
- `GET /api/v1/audit-logs`

## Testing

```bash
bun test
```
