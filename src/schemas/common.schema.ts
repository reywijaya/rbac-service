import { t } from 'elysia';

export const UuidParamSchema = t.Object({
  id: t.String({ format: 'uuid' }),
});

export const PaginationQuerySchema = {
  page: t.Optional(t.Numeric({ minimum: 1, default: 1 })),
  limit: t.Optional(t.Numeric({ minimum: 1, maximum: 100, default: 20 })),
};

export const ErrorResponseSchema = t.Object({
  error: t.Object({
    code: t.String(),
    message: t.String(),
    details: t.Optional(t.Any()),
  }),
});
