import { Elysia } from 'elysia';
import { extractClientIp } from '../lib/audit';
import { requirePermission } from '../plugins/auth-guard';
import { UuidParamSchema } from '../schemas/common.schema';
import {
  CreatePermissionBodySchema,
  ListPermissionsQuerySchema,
} from '../schemas/permissions.schema';
import {
  createPermission,
  deletePermission,
  listPermissions,
} from '../services/permissions.service';

export const permissionsRoutes = new Elysia({ prefix: '/api/v1/permissions' })
  .get(
    '/',
    async ({ query, request }) => {
      await requirePermission(request, ['rbac:roles:manage', 'rbac:services:manage']);
      return listPermissions(query);
    },
    {
      query: ListPermissionsQuerySchema,
      detail: {
        tags: ['Permissions'],
        summary: 'List permissions filterable by service_id, resource, or search',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .post(
    '/',
    async ({ body, request, set }) => {
      const actor = await requirePermission(request, 'rbac:roles:manage');
      const ip = extractClientIp(request);
      const created = await createPermission(body, actor.id, ip);
      set.status = 201;
      return created;
    },
    {
      body: CreatePermissionBodySchema,
      detail: {
        tags: ['Permissions'],
        summary: 'Register a permission with code <service_slug>:<resource>:<action>',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .delete(
    '/:id',
    async ({ params, request }) => {
      const actor = await requirePermission(request, 'rbac:roles:manage');
      const ip = extractClientIp(request);
      return deletePermission(params.id, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      detail: {
        tags: ['Permissions'],
        summary: 'Delete a non-system permission',
        security: [{ bearerAuth: [] }],
      },
    }
  );
