import { Elysia } from 'elysia';
import { extractClientIp } from '../lib/audit';
import { badRequest } from '../lib/errors';
import { requireAuth } from '../plugins/auth-guard';
import {
  LoginBodySchema,
  LogoutBodySchema,
  RefreshTokenBodySchema,
} from '../schemas/auth.schema';
import { loginUser, logoutSession, refreshSession } from '../services/auth.service';

export const authRoutes = new Elysia({ prefix: '/api/v1/auth' })
  .post(
    '/login',
    async ({ body, request, set }) => {
      const identifier = body.identifier ?? body.email ?? body.username;
      if (!identifier) {
        throw badRequest('Provide identifier, email, or username.');
      }
      const ip = extractClientIp(request);
      const result = await loginUser(identifier, body.password, ip);
      set.status = 200;
      return result;
    },
    {
      body: LoginBodySchema,
      detail: {
        tags: ['Auth'],
        summary: 'Authenticate credentials and issue dual tokens (15m JWT + 7d refresh)',
      },
    }
  )
  .post(
    '/refresh',
    async ({ body, request }) => {
      const ip = extractClientIp(request);
      return refreshSession(body.refresh_token, ip);
    },
    {
      body: RefreshTokenBodySchema,
      detail: {
        tags: ['Auth'],
        summary: 'Rotate refresh token and issue a fresh token pair',
      },
    }
  )
  .post(
    '/logout',
    async ({ body, request }) => {
      const principal = await requireAuth(request);
      const ip = extractClientIp(request);
      return logoutSession(principal.id, body?.refresh_token, ip);
    },
    {
      body: LogoutBodySchema,
      detail: {
        tags: ['Auth'],
        summary: 'Revoke active refresh token session',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .get(
    '/me',
    async ({ request }) => {
      const principal = await requireAuth(request);
      return {
        user: {
          id: principal.id,
          email: principal.email,
          username: principal.username,
          full_name: principal.fullName,
          is_active: principal.isActive,
        },
        roles: principal.roles,
        permissions: principal.permissions,
      };
    },
    {
      detail: {
        tags: ['Auth'],
        summary: 'Introspect current authenticated subject, roles, and unique permission codes',
        security: [{ bearerAuth: [] }],
      },
    }
  );
