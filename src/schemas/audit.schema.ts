import { t } from 'elysia';
import { PaginationQuerySchema } from './common.schema';

export const ListAuditLogsQuerySchema = t.Object({
  ...PaginationQuerySchema,
  actor_id: t.Optional(t.String({ format: 'uuid' })),
  action: t.Optional(t.String()),
  target_type: t.Optional(t.String()),
  startDate: t.Optional(t.String()),
  endDate: t.Optional(t.String()),
});
