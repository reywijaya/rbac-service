import { Elysia } from 'elysia';
import { requirePermission } from '../plugins/auth-guard';
import { ListAuditLogsQuerySchema } from '../schemas/audit.schema';
import { listAuditLogs } from '../services/audit.service';

export const auditRoutes = new Elysia({ prefix: '/api/v1/audit-logs' }).get(
  '/',
  async ({ query, request }) => {
    await requirePermission(request, 'rbac:audit:read');
    return listAuditLogs(query);
  },
  {
    query: ListAuditLogsQuerySchema,
    detail: {
      tags: ['Audit'],
      summary: 'Query paginated audit logs with actor, action, target_type, and date range filters',
      security: [{ bearerAuth: [] }],
    },
  }
);
