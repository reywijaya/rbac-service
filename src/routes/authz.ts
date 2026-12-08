import { Elysia } from 'elysia';
import { requireServiceApiKeyOrAdmin } from '../plugins/auth-guard';
import { UuidParamSchema } from '../schemas/common.schema';
import {
  BatchAuthzCheckBodySchema,
  IntrospectUserPermissionsQuerySchema,
  SingleAuthzCheckBodySchema,
} from '../schemas/authz.schema';
import {
  checkBatchPermissions,
  checkSinglePermission,
  introspectUserPermissions,
} from '../services/authz.service';

export const authzRoutes = new Elysia({ prefix: '/api/v1/authz' })
  .post(
    '/check',
    async ({ body, request }) => {
      await requireServiceApiKeyOrAdmin(request);
      return checkSinglePermission(body.user_id, body.permission);
    },
    {
      body: SingleAuthzCheckBodySchema,
      detail: {
        tags: ['Authz'],
        summary: 'Evaluate a single permission check for a user in a single SQL round-trip',
        security: [{ apiKeyAuth: [] }, { bearerAuth: [] }],
      },
    }
  )
  .post(
    '/batch-check',
    async ({ body, request }) => {
      await requireServiceApiKeyOrAdmin(request);
      return checkBatchPermissions(body.user_id, body.permissions);
    },
    {
      body: BatchAuthzCheckBodySchema,
      detail: {
        tags: ['Authz'],
        summary: 'Batch evaluate multiple permission checks for a user',
        security: [{ apiKeyAuth: [] }, { bearerAuth: [] }],
      },
    }
  )
  .get(
    '/users/:id/permissions',
    async ({ params, query, request }) => {
      await requireServiceApiKeyOrAdmin(request);
      return introspectUserPermissions(params.id, query.service);
    },
    {
      params: UuidParamSchema,
      query: IntrospectUserPermissionsQuerySchema,
      detail: {
        tags: ['Authz'],
        summary: 'Introspect all effective permissions for a user, optionally filtered by service slug',
        security: [{ apiKeyAuth: [] }, { bearerAuth: [] }],
      },
    }
  );
