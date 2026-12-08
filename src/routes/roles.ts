import { Elysia } from 'elysia';
import { extractClientIp } from '../lib/audit';
import { requirePermission } from '../plugins/auth-guard';
import { UuidParamSchema } from '../schemas/common.schema';
import {
  CreateRoleBodySchema,
  ReplaceRolePermissionsBodySchema,
  UpdateRoleBodySchema,
} from '../schemas/roles.schema';
import {
  createRole,
  deleteRole,
  getRoleById,
  listRoles,
  replaceRolePermissions,
  updateRole,
} from '../services/roles.service';

export const rolesRoutes = new Elysia({ prefix: '/api/v1/roles' })
  .get(
    '/',
    async ({ request }) => {
      await requirePermission(request, ['rbac:roles:manage', 'rbac:users:read', 'rbac:users:write']);
      return listRoles();
    },
    {
      detail: {
        tags: ['Roles'],
        summary: 'List all global and service-scoped roles with permission counters',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .post(
    '/',
    async ({ body, request, set }) => {
      const actor = await requirePermission(request, 'rbac:roles:manage');
      const ip = extractClientIp(request);
      const created = await createRole(body, actor.id, ip);
      set.status = 201;
      return created;
    },
    {
      body: CreateRoleBodySchema,
      detail: {
        tags: ['Roles'],
        summary: 'Create a new global or service-scoped role',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .get(
    '/:id',
    async ({ params, request }) => {
      await requirePermission(request, 'rbac:roles:manage');
      return getRoleById(params.id);
    },
    {
      params: UuidParamSchema,
      detail: {
        tags: ['Roles'],
        summary: 'Get role details including full list of assigned permissions',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .patch(
    '/:id',
    async ({ params, body, request }) => {
      const actor = await requirePermission(request, 'rbac:roles:manage');
      const ip = extractClientIp(request);
      return updateRole(params.id, body, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      body: UpdateRoleBodySchema,
      detail: {
        tags: ['Roles'],
        summary: 'Update role metadata (slug immutable on system roles)',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .delete(
    '/:id',
    async ({ params, request }) => {
      const actor = await requirePermission(request, 'rbac:roles:manage');
      const ip = extractClientIp(request);
      return deleteRole(params.id, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      detail: {
        tags: ['Roles'],
        summary: 'Delete a non-system role (403 Forbidden on system roles)',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .put(
    '/:id/permissions',
    async ({ params, body, request }) => {
      const actor = await requirePermission(request, 'rbac:roles:manage');
      const ip = extractClientIp(request);
      return replaceRolePermissions(params.id, body.permission_ids, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      body: ReplaceRolePermissionsBodySchema,
      detail: {
        tags: ['Roles'],
        summary: 'Replace attached permissions on a role (protected on super_admin)',
        security: [{ bearerAuth: [] }],
      },
    }
  );
