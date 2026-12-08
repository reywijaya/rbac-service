import { prisma } from '../lib/prisma';
import { notFound } from '../lib/errors';

interface SingleCheckRow {
  is_active: boolean;
  role_slug: string | null;
  permission_code: string | null;
}

interface IntrospectRow {
  is_active: boolean;
  role_slug: string | null;
  permission_code: string | null;
  resource: string | null;
  action: string | null;
  service_slug: string | null;
}

const DENIAL_REASON = 'User is inactive or missing required permission.';

/**
 * Evaluates a single permission check in a single relational SQL round-trip:
 * users -> user_roles -> roles -> role_permissions -> permissions.
 */
export async function checkSinglePermission(userId: string, permission: string) {
  const rows = await prisma.$queryRaw<SingleCheckRow[]>`
    SELECT
      u.is_active AS is_active,
      r.slug AS role_slug,
      p.code AS permission_code
    FROM users u
    LEFT JOIN user_roles ur ON ur.user_id = u.id
    LEFT JOIN roles r ON r.id = ur.role_id
    LEFT JOIN role_permissions rp ON rp.role_id = r.id
    LEFT JOIN permissions p ON p.id = rp.permission_id AND p.code = ${permission}
    WHERE u.id = ${userId}::uuid
  `;

  if (rows.length === 0 || !rows[0]?.is_active) {
    return {
      allowed: false,
      user_id: userId,
      permission,
      reason: DENIAL_REASON,
    };
  }

  const matchedRoles = Array.from(
    new Set(
      rows
        .filter((row) => row.permission_code === permission && row.role_slug !== null)
        .map((row) => row.role_slug as string)
    )
  );

  if (matchedRoles.length === 0) {
    return {
      allowed: false,
      user_id: userId,
      permission,
      reason: DENIAL_REASON,
    };
  }

  return {
    allowed: true,
    user_id: userId,
    permission,
    matched_roles: matchedRoles,
  };
}

/**
 * Evaluates multiple permissions for a user in a single relational SQL round-trip.
 */
export async function checkBatchPermissions(userId: string, permissions: string[]) {
  const uniquePermissions = Array.from(new Set(permissions));

  const rows = await prisma.$queryRaw<SingleCheckRow[]>`
    SELECT
      u.is_active AS is_active,
      r.slug AS role_slug,
      p.code AS permission_code
    FROM users u
    LEFT JOIN user_roles ur ON ur.user_id = u.id
    LEFT JOIN roles r ON r.id = ur.role_id
    LEFT JOIN role_permissions rp ON rp.role_id = r.id
    LEFT JOIN permissions p ON p.id = rp.permission_id AND p.code = ANY(${uniquePermissions}::text[])
    WHERE u.id = ${userId}::uuid
  `;

  const isActive = rows.length > 0 && Boolean(rows[0]?.is_active);
  const matchedByPermission = new Map<string, Set<string>>();

  if (isActive) {
    for (const row of rows) {
      if (row.permission_code && row.role_slug) {
        let set = matchedByPermission.get(row.permission_code);
        if (!set) {
          set = new Set<string>();
          matchedByPermission.set(row.permission_code, set);
        }
        set.add(row.role_slug);
      }
    }
  }

  const results: Record<
    string,
    { allowed: boolean; matched_roles?: string[]; reason?: string }
  > = {};

  for (const perm of uniquePermissions) {
    const matched = matchedByPermission.get(perm);
    if (isActive && matched && matched.size > 0) {
      results[perm] = {
        allowed: true,
        matched_roles: Array.from(matched),
      };
    } else {
      results[perm] = {
        allowed: false,
        reason: DENIAL_REASON,
      };
    }
  }

  return {
    user_id: userId,
    is_active: isActive,
    results,
  };
}

/**
 * Introspects all effective permissions for a user, optionally filtered by service slug.
 */
export async function introspectUserPermissions(userId: string, serviceSlug?: string) {
  const rows = await prisma.$queryRaw<IntrospectRow[]>`
    SELECT
      u.is_active AS is_active,
      r.slug AS role_slug,
      p.code AS permission_code,
      p.resource AS resource,
      p.action AS action,
      s.slug AS service_slug
    FROM users u
    LEFT JOIN user_roles ur ON ur.user_id = u.id
    LEFT JOIN roles r ON r.id = ur.role_id
    LEFT JOIN role_permissions rp ON rp.role_id = r.id
    LEFT JOIN permissions p ON p.id = rp.permission_id
    LEFT JOIN services s ON s.id = p.service_id
    WHERE u.id = ${userId}::uuid
  `;

  if (rows.length === 0) {
    throw notFound('User not found.');
  }

  const isActive = Boolean(rows[0]?.is_active);
  if (!isActive) {
    return {
      user_id: userId,
      is_active: false,
      roles: [] as string[],
      permissions: [] as string[],
    };
  }

  const roles = new Set<string>();
  const permissions = new Set<string>();
  const normalizedService = serviceSlug?.trim().toLowerCase();

  for (const row of rows) {
    if (row.role_slug) {
      roles.add(row.role_slug);
    }
    if (row.permission_code) {
      if (!normalizedService || row.service_slug?.toLowerCase() === normalizedService) {
        permissions.add(row.permission_code);
      }
    }
  }

  return {
    user_id: userId,
    is_active: true,
    roles: Array.from(roles).sort(),
    permissions: Array.from(permissions).sort(),
  };
}
