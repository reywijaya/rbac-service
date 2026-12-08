import { t } from 'elysia';

export const SingleAuthzCheckBodySchema = t.Object({
  user_id: t.String({ format: 'uuid' }),
  permission: t.String({ minLength: 3, maxLength: 255 }),
});

export const BatchAuthzCheckBodySchema = t.Object({
  user_id: t.String({ format: 'uuid' }),
  permissions: t.Array(t.String({ minLength: 3, maxLength: 255 }), { minItems: 1, maxItems: 100 }),
});

export const IntrospectUserPermissionsQuerySchema = t.Object({
  service: t.Optional(t.String()),
});
