import { t } from 'elysia';

export const CreateServiceBodySchema = t.Object({
  name: t.String({ minLength: 1, maxLength: 255 }),
  slug: t.String({ minLength: 2, maxLength: 100, pattern: '^[a-z0-9-]+$' }),
  description: t.Optional(t.String({ maxLength: 1000 })),
});

export const UpdateServiceBodySchema = t.Object({
  name: t.Optional(t.String({ minLength: 1, maxLength: 255 })),
  description: t.Optional(t.String({ maxLength: 1000 })),
  is_active: t.Optional(t.Boolean()),
});
