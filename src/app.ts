import { Elysia } from 'elysia';
import { HttpError } from './lib/errors';
import { prisma } from './lib/prisma';
import { corsPlugin } from './plugins/cors';
import { securityHeadersPlugin } from './plugins/security';
import { swaggerPlugin } from './plugins/swagger';
import { auditRoutes } from './routes/audit';
import { authRoutes } from './routes/auth';
import { authzRoutes } from './routes/authz';
import { permissionsRoutes } from './routes/permissions';
import { rolesRoutes } from './routes/roles';
import { servicesRoutes } from './routes/services';
import { usersRoutes } from './routes/users';

export function createApp() {
  return new Elysia()
    .use(corsPlugin)
    .use(securityHeadersPlugin)
    .use(swaggerPlugin)
    .onError(({ code, error, set }) => {
      if (error instanceof HttpError) {
        set.status = error.status;
        if (
          error.status === 429 &&
          error.details &&
          typeof error.details === 'object' &&
          'retry_after' in error.details
        ) {
          set.headers['retry-after'] = String(
            (error.details as { retry_after: number }).retry_after
          );
        }
        return {
          error: {
            code: error.code,
            message: error.message,
            ...(error.details !== undefined ? { details: error.details } : {}),
          },
        };
      }

      if (code === 'VALIDATION') {
        set.status = 400;
        return {
          error: {
            code: 'VALIDATION_ERROR',
            message: error instanceof Error ? error.message : 'Invalid request payload.',
          },
        };
      }

      if (code === 'NOT_FOUND') {
        set.status = 404;
        return {
          error: {
            code: 'NOT_FOUND',
            message: 'Route not found.',
          },
        };
      }

      console.error('[rbac-service] Unhandled error:', error);
      set.status = 500;
      return {
        error: {
          code: 'INTERNAL_SERVER_ERROR',
          message: 'An unexpected internal error occurred.',
        },
      };
    })
    .get(
      '/health',
      async ({ set }) => {
        try {
          await prisma.$queryRaw`SELECT 1`;
          return {
            status: 'ok',
            service: 'rbac-service',
            timestamp: new Date().toISOString(),
          };
        } catch {
          set.status = 503;
          return {
            status: 'error',
            service: 'rbac-service',
            message: 'Database connectivity check failed.',
          };
        }
      },
      {
        detail: {
          tags: ['Health'],
          summary: 'Liveness and PostgreSQL readiness check',
        },
      }
    )
    .use(authRoutes)
    .use(usersRoutes)
    .use(rolesRoutes)
    .use(permissionsRoutes)
    .use(servicesRoutes)
    .use(authzRoutes)
    .use(auditRoutes);
}

export type RbacApp = ReturnType<typeof createApp>;
