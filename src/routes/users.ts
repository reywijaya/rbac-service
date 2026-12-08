import { Elysia } from 'elysia';
import { extractClientIp } from '../lib/audit';
import { badRequest } from '../lib/errors';
import { requirePermission } from '../plugins/auth-guard';
import { UuidParamSchema } from '../schemas/common.schema';
import {
  CreateUserBodySchema,
  ListUsersQuerySchema,
  ReplaceUserRolesBodySchema,
  ResetPasswordBodySchema,
  UpdateUserBodySchema,
} from '../schemas/users.schema';
import {
  createUser,
  getUserById,
  listUsers,
  replaceUserRoles,
  resetUserPassword,
  updateUser,
} from '../services/users.service';

export const usersRoutes = new Elysia({ prefix: '/api/v1/users' })
  .get(
    '/',
    async ({ query, request }) => {
      await requirePermission(request, ['rbac:users:read', 'rbac:users:write']);
      return listUsers({
        page: query.page,
        limit: query.limit,
        search: query.search,
        is_active: query.is_active,
        role_id: query.role_id,
      });
    },
    {
      query: ListUsersQuerySchema,
      detail: {
        tags: ['Users'],
        summary: 'List paginated users with search, active status, and role filters',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .post(
    '/',
    async ({ body, request, set }) => {
      const actor = await requirePermission(request, 'rbac:users:write');
      const ip = extractClientIp(request);
      const user = await createUser(body, actor.id, ip);
      set.status = 201;
      return user;
    },
    {
      body: CreateUserBodySchema,
      detail: {
        tags: ['Users'],
        summary: 'Create user with Argon2id password hash and optional initial role bindings',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .get(
    '/:id',
    async ({ params, request }) => {
      await requirePermission(request, ['rbac:users:read', 'rbac:users:write']);
      return getUserById(params.id);
    },
    {
      params: UuidParamSchema,
      detail: {
        tags: ['Users'],
        summary: 'Get user profile, assigned roles, and effective permission sets',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .patch(
    '/:id',
    async ({ params, body, request }) => {
      const actor = await requirePermission(request, 'rbac:users:write');
      const ip = extractClientIp(request);
      return updateUser(params.id, body, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      body: UpdateUserBodySchema,
      detail: {
        tags: ['Users'],
        summary: 'Partially update user full_name, email, or is_active state',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .post(
    '/:id/reset-password',
    async ({ params, body, request }) => {
      const actor = await requirePermission(request, 'rbac:users:write');
      const nextPassword = body.password ?? body.new_password;
      if (!nextPassword) {
        throw badRequest('Either password or new_password is required.');
      }
      const ip = extractClientIp(request);
      return resetUserPassword(params.id, nextPassword, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      body: ResetPasswordBodySchema,
      detail: {
        tags: ['Users'],
        summary: 'Admin-triggered password reset and refresh token invalidation',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .put(
    '/:id/roles',
    async ({ params, body, request }) => {
      const actor = await requirePermission(request, 'rbac:users:write');
      const ip = extractClientIp(request);
      return replaceUserRoles(params.id, body.role_ids, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      body: ReplaceUserRolesBodySchema,
      detail: {
        tags: ['Users'],
        summary: 'Atomically replace assigned role bindings for a user',
        security: [{ bearerAuth: [] }],
      },
    }
  );
