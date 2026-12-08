import { t } from 'elysia';
import { PaginationQuerySchema } from './common.schema';

export const ListUsersQuerySchema = t.Object({
  ...PaginationQuerySchema,
  search: t.Optional(t.String()),
  is_active: t.Optional(t.Union([t.Literal('true'), t.Literal('false')])),
  role_id: t.Optional(t.String({ format: 'uuid' })),
});

export const CreateUserBodySchema = t.Object({
  email: t.String({ format: 'email', maxLength: 255 }),
  username: t.String({ minLength: 3, maxLength: 100, pattern: '^[a-zA-Z0-9._-]+$' }),
  full_name: t.String({ minLength: 1, maxLength: 255 }),
  password: t.String({ minLength: 8, maxLength: 128 }),
  is_active: t.Optional(t.Boolean({ default: true })),
  role_ids: t.Optional(t.Array(t.String({ format: 'uuid' }))),
});

export const UpdateUserBodySchema = t.Object({
  full_name: t.Optional(t.String({ minLength: 1, maxLength: 255 })),
  email: t.Optional(t.String({ format: 'email', maxLength: 255 })),
  is_active: t.Optional(t.Boolean()),
});

export const ResetPasswordBodySchema = t.Object({
  password: t.Optional(t.String({ minLength: 8, maxLength: 128 })),
  new_password: t.Optional(t.String({ minLength: 8, maxLength: 128 })),
});

export const ReplaceUserRolesBodySchema = t.Object({
  role_ids: t.Array(t.String({ format: 'uuid' })),
});
