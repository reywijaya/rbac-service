import { Elysia } from 'elysia';
import { extractClientIp } from '../lib/audit';
import { requirePermission } from '../plugins/auth-guard';
import { UuidParamSchema } from '../schemas/common.schema';
import { CreateServiceBodySchema, UpdateServiceBodySchema } from '../schemas/services.schema';
import {
  createService,
  listServices,
  rotateServiceApiKey,
  updateService,
} from '../services/services.service';

export const servicesRoutes = new Elysia({ prefix: '/api/v1/services' })
  .get(
    '/',
    async ({ request }) => {
      await requirePermission(request, ['rbac:services:manage', 'rbac:roles:manage', 'rbac:admin:access']);
      return listServices();
    },
    {
      detail: {
        tags: ['Services'],
        summary: 'List registered downstream microservices and metadata',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .post(
    '/',
    async ({ body, request, set }) => {
      const actor = await requirePermission(request, 'rbac:services:manage');
      const ip = extractClientIp(request);
      const created = await createService(body, actor.id, ip);
      set.status = 201;
      return created;
    },
    {
      body: CreateServiceBodySchema,
      detail: {
        tags: ['Services'],
        summary: 'Register a microservice and return plaintext api_key once',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .patch(
    '/:id',
    async ({ params, body, request }) => {
      const actor = await requirePermission(request, 'rbac:services:manage');
      const ip = extractClientIp(request);
      return updateService(params.id, body, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      body: UpdateServiceBodySchema,
      detail: {
        tags: ['Services'],
        summary: 'Update service metadata or active status',
        security: [{ bearerAuth: [] }],
      },
    }
  )
  .post(
    '/:id/rotate-key',
    async ({ params, request }) => {
      const actor = await requirePermission(request, 'rbac:services:manage');
      const ip = extractClientIp(request);
      return rotateServiceApiKey(params.id, actor.id, ip);
    },
    {
      params: UuidParamSchema,
      detail: {
        tags: ['Services'],
        summary: 'Invalidate old API key hash and issue a new plaintext api_key once',
        security: [{ bearerAuth: [] }],
      },
    }
  );
