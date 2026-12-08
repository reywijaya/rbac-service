import { t } from 'elysia';

export const CreateRoleBodySchema = t.Object({
  name: t.String({ minLength: 1, maxLength: 255 }),
  slug: t.String({ minLength: 2, maxLength: 100, pattern: '^[a-z0-9_-]+$' }),
  description: t.Optional(t.String({ maxLength: 1000 })),
  service_id: t.Optional(t.Union([t.String({ format: 'uuid' }), t.Null()])),
});

export const UpdateRoleBodySchema = t.Object({
  name: t.Optional(t.String({ minLength: 1, maxLength: 255 })),
  slug: t.Optional(t.String({ minLength: 2, maxLength: 100, pattern: '^[a-z0-9_-]+$' })),
  description: t.Optional(t.String({ maxLength: 1000 })),
});

export const ReplaceRolePermissionsBodySchema = t.Object({
  permission_ids: t.Array(t.String({ format: 'uuid' })),
});
