import { t } from 'elysia';

export const ListPermissionsQuerySchema = t.Object({
  service_id: t.Optional(t.String({ format: 'uuid' })),
  resource: t.Optional(t.String()),
  search: t.Optional(t.String()),
});

export const CreatePermissionBodySchema = t.Object({
  service_id: t.String({ format: 'uuid' }),
  resource: t.String({ minLength: 1, maxLength: 100, pattern: '^[a-z0-9_-]+$' }),
  action: t.String({ minLength: 1, maxLength: 100, pattern: '^[a-z0-9_-]+$' }),
  description: t.Optional(t.String({ maxLength: 1000 })),
});
