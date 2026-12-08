import { prisma } from '../lib/prisma';
import { sha256 } from '../lib/crypto';
import { forbidden, unauthorized } from '../lib/errors';
import { verifyAccessToken } from './jwt';

export interface AuthenticatedPrincipal {
  id: string;
  email: string;
  username: string;
  fullName: string;
  isActive: boolean;
  roles: string[];
  permissions: string[];
}

export interface AuthzCallerContext {
  kind: 'service' | 'admin';
  serviceId?: string;
  serviceSlug?: string;
  principal?: AuthenticatedPrincipal;
}

function extractBearerToken(request: Request): string {
  const authHeader = request.headers.get('authorization');
  if (!authHeader) {
    throw unauthorized('Missing Authorization header.');
  }
  const [scheme, token] = authHeader.split(' ');
  if (scheme?.toLowerCase() !== 'bearer' || !token) {
    throw unauthorized('Invalid Authorization header format. Expected Bearer token.');
  }
  return token;
}

/**
 * Verifies the Bearer JWT and hydrates the active user's latest roles & permissions from PostgreSQL.
 */
export async function requireAuth(request: Request): Promise<AuthenticatedPrincipal> {
  const token = extractBearerToken(request);

  let claims;
  try {
    claims = await verifyAccessToken(token);
  } catch {
    throw unauthorized('Invalid or expired access token.');
  }

  const user = await prisma.user.findUnique({
    where: { id: claims.sub },
    select: {
      id: true,
      email: true,
      username: true,
      fullName: true,
      isActive: true,
      userRoles: {
        select: {
          role: {
            select: {
              slug: true,
              rolePermissions: {
                select: {
                  permission: {
                    select: {
                      code: true,
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
  });

  if (!user) {
    throw unauthorized('Subject account no longer exists.');
  }

  if (!user.isActive) {
    throw forbidden('Account is deactivated.');
  }

  const rolesSet = new Set<string>();
  const permissionsSet = new Set<string>();

  for (const ur of user.userRoles) {
    rolesSet.add(ur.role.slug);
    for (const rp of ur.role.rolePermissions) {
      permissionsSet.add(rp.permission.code);
    }
  }

  return {
    id: user.id,
    email: user.email,
    username: user.username,
    fullName: user.fullName,
    isActive: user.isActive,
    roles: Array.from(rolesSet),
    permissions: Array.from(permissionsSet),
  };
}

/**
 * Requires the authenticated user to possess at least one of the specified permissions (or super_admin).
 */
export async function requirePermission(
  request: Request,
  allowedPermissions: string | string[]
): Promise<AuthenticatedPrincipal> {
  const principal = await requireAuth(request);
  const required = Array.isArray(allowedPermissions) ? allowedPermissions : [allowedPermissions];

  if (principal.roles.includes('super_admin')) {
    return principal;
  }

  const hasAny = required.some((perm) => principal.permissions.includes(perm));
  if (!hasAny) {
    throw forbidden(`Missing required permission: ${required.join(' or ')}`);
  }

  return principal;
}

/**
 * Authorizes either a downstream microservice via X-API-Key or an authenticated Admin via Bearer JWT.
 */
export async function requireServiceApiKeyOrAdmin(request: Request): Promise<AuthzCallerContext> {
  const apiKey = request.headers.get('x-api-key');

  if (apiKey) {
    const hash = sha256(apiKey.trim());
    const service = await prisma.service.findFirst({
      where: {
        apiKeyHash: hash,
        isActive: true,
      },
      select: {
        id: true,
        slug: true,
      },
    });

    if (!service) {
      throw unauthorized('Invalid or inactive X-API-Key.');
    }

    return {
      kind: 'service',
      serviceId: service.id,
      serviceSlug: service.slug,
    };
  }

  const principal = await requirePermission(request, ['rbac:admin:access', 'rbac:services:manage', 'rbac:users:read']);
  return {
    kind: 'admin',
    principal,
  };
}
