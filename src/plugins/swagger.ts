import { swagger } from '@elysiajs/swagger';

export const swaggerPlugin = swagger({
  path: '/docs',
  documentation: {
    info: {
      title: 'Centralized RBAC User Service API',
      version: '1.0.0',
      description:
        'Authoritative authentication provider and centralized role-based access control (RBAC) authorization engine for downstream microservices and the Admin SPA.',
    },
    tags: [
      { name: 'Auth', description: 'Authentication, token issuance, rotation, and session introspection' },
      { name: 'Users', description: 'User account lifecycle, password resets, and role bindings' },
      { name: 'Roles', description: 'Global and service-scoped role management' },
      { name: 'Permissions', description: 'Fine-grained service:resource:action permission registry' },
      { name: 'Services', description: 'Downstream microservice registry and API key rotation' },
      { name: 'Authz', description: 'High-performance single and batch authorization evaluation' },
      { name: 'Audit', description: 'Immutable administrative audit trail' },
    ],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: 'http',
          scheme: 'bearer',
          bearerFormat: 'JWT',
          description: 'JWT Access Token issued by /api/v1/auth/login',
        },
        apiKeyAuth: {
          type: 'apiKey',
          in: 'header',
          name: 'X-API-Key',
          description: 'Downstream microservice API key issued by /api/v1/services',
        },
      },
    },
  },
});
