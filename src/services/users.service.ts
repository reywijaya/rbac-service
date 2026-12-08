import type { Prisma } from '@prisma/client';
import { prisma } from '../lib/prisma';
import { hashPassword, validatePasswordEntropy } from '../lib/crypto';
import { badRequest, conflict, notFound } from '../lib/errors';
import { recordAuditLog } from '../lib/audit';

function serializeUserSummary(user: {
  id: string;
  email: string;
  username: string;
  fullName: string;
  isActive: boolean;
  createdAt: Date;
  updatedAt: Date;
  userRoles?: Array<{
    role: {
      id: string;
      name: string;
      slug: string;
      serviceId: string | null;
      isSystem: boolean;
    };
  }>;
}) {
  return {
    id: user.id,
    email: user.email,
    username: user.username,
    full_name: user.fullName,
    is_active: user.isActive,
    created_at: user.createdAt.toISOString(),
    updated_at: user.updatedAt.toISOString(),
    ...(user.userRoles
      ? {
          roles: user.userRoles.map((ur) => ({
            id: ur.role.id,
            name: ur.role.name,
            slug: ur.role.slug,
            service_id: ur.role.serviceId,
            is_system: ur.role.isSystem,
          })),
        }
      : {}),
  };
}

export async function listUsers(params: {
  page?: number;
  limit?: number;
  search?: string;
  is_active?: 'true' | 'false';
  role_id?: string;
}) {
  const page = params.page ?? 1;
  const limit = params.limit ?? 20;
  const skip = (page - 1) * limit;

  const where: Prisma.UserWhereInput = {};

  if (params.search?.trim()) {
    const q = params.search.trim();
    where.OR = [
      { email: { contains: q, mode: 'insensitive' } },
      { username: { contains: q, mode: 'insensitive' } },
      { fullName: { contains: q, mode: 'insensitive' } },
    ];
  }

  if (params.is_active === 'true') {
    where.isActive = true;
  } else if (params.is_active === 'false') {
    where.isActive = false;
  }

  if (params.role_id) {
    where.userRoles = {
      some: { roleId: params.role_id },
    };
  }

  const [total, users] = await Promise.all([
    prisma.user.count({ where }),
    prisma.user.findMany({
      where,
      skip,
      take: limit,
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        email: true,
        username: true,
        fullName: true,
        isActive: true,
        createdAt: true,
        updatedAt: true,
        userRoles: {
          select: {
            role: {
              select: {
                id: true,
                name: true,
                slug: true,
                serviceId: true,
                isSystem: true,
              },
            },
          },
        },
      },
    }),
  ]);

  return {
    data: users.map(serializeUserSummary),
    meta: {
      page,
      limit,
      total,
      total_pages: Math.max(1, Math.ceil(total / limit)),
    },
  };
}

export async function createUser(
  input: {
    email: string;
    username: string;
    full_name: string;
    password: string;
    is_active?: boolean;
    role_ids?: string[];
  },
  actorId: string,
  ipAddress: string
) {
  const entropy = validatePasswordEntropy(input.password);
  if (!entropy.valid) {
    throw badRequest(entropy.reason || 'Password does not meet complexity requirements.');
  }

  const normalizedEmail = input.email.trim().toLowerCase();
  const normalizedUsername = input.username.trim();

  const existing = await prisma.user.findFirst({
    where: {
      OR: [
        { email: { equals: normalizedEmail, mode: 'insensitive' } },
        { username: { equals: normalizedUsername, mode: 'insensitive' } },
      ],
    },
    select: { id: true, email: true, username: true },
  });

  if (existing) {
    throw conflict('A user with this email or username already exists.');
  }

  const roleIds = Array.from(new Set(input.role_ids ?? []));
  if (roleIds.length > 0) {
    const validRolesCount = await prisma.role.count({
      where: { id: { in: roleIds } },
    });
    if (validRolesCount !== roleIds.length) {
      throw badRequest('One or more specified role_ids do not exist.');
    }
  }

  const passwordHash = await hashPassword(input.password);

  const created = await prisma.$transaction(async (tx) => {
    const user = await tx.user.create({
      data: {
        email: normalizedEmail,
        username: normalizedUsername,
        fullName: input.full_name.trim(),
        passwordHash,
        isActive: input.is_active ?? true,
        userRoles:
          roleIds.length > 0
            ? {
                create: roleIds.map((roleId) => ({
                  roleId,
                  assignedBy: actorId,
                })),
              }
            : undefined,
      },
      select: {
        id: true,
        email: true,
        username: true,
        fullName: true,
        isActive: true,
        createdAt: true,
        updatedAt: true,
        userRoles: {
          select: {
            role: {
              select: {
                id: true,
                name: true,
                slug: true,
                serviceId: true,
                isSystem: true,
              },
            },
          },
        },
      },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'user.created',
        targetType: 'user',
        targetId: user.id,
        metadata: {
          before: null,
          after: {
            email: user.email,
            username: user.username,
            full_name: user.fullName,
            is_active: user.isActive,
            role_ids: roleIds,
          },
        },
        ipAddress,
      },
      tx
    );

    return user;
  });

  return serializeUserSummary(created);
}

export async function getUserById(id: string) {
  const user = await prisma.user.findUnique({
    where: { id },
    select: {
      id: true,
      email: true,
      username: true,
      fullName: true,
      isActive: true,
      createdAt: true,
      updatedAt: true,
      userRoles: {
        select: {
          assignedAt: true,
          role: {
            select: {
              id: true,
              name: true,
              slug: true,
              description: true,
              serviceId: true,
              isSystem: true,
              rolePermissions: {
                select: {
                  permission: {
                    select: {
                      id: true,
                      code: true,
                      resource: true,
                      action: true,
                      serviceId: true,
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
    throw notFound('User not found.');
  }

  const effectivePermissionsMap = new Map<
    string,
    { id: string; code: string; resource: string; action: string; service_id: string }
  >();

  for (const ur of user.userRoles) {
    for (const rp of ur.role.rolePermissions) {
      const p = rp.permission;
      if (!effectivePermissionsMap.has(p.code)) {
        effectivePermissionsMap.set(p.code, {
          id: p.id,
          code: p.code,
          resource: p.resource,
          action: p.action,
          service_id: p.serviceId,
        });
      }
    }
  }

  return {
    id: user.id,
    email: user.email,
    username: user.username,
    full_name: user.fullName,
    is_active: user.isActive,
    created_at: user.createdAt.toISOString(),
    updated_at: user.updatedAt.toISOString(),
    roles: user.userRoles.map((ur) => ({
      id: ur.role.id,
      name: ur.role.name,
      slug: ur.role.slug,
      description: ur.role.description,
      service_id: ur.role.serviceId,
      is_system: ur.role.isSystem,
      assigned_at: ur.assignedAt.toISOString(),
    })),
    effective_permissions: Array.from(effectivePermissionsMap.keys()).sort(),
    permission_details: Array.from(effectivePermissionsMap.values()),
  };
}

export async function updateUser(
  id: string,
  input: {
    full_name?: string;
    email?: string;
    is_active?: boolean;
  },
  actorId: string,
  ipAddress: string
) {
  const existing = await prisma.user.findUnique({
    where: { id },
    select: {
      id: true,
      email: true,
      username: true,
      fullName: true,
      isActive: true,
    },
  });

  if (!existing) {
    throw notFound('User not found.');
  }

  if (input.email && input.email.trim().toLowerCase() !== existing.email.toLowerCase()) {
    const emailTaken = await prisma.user.findFirst({
      where: {
        email: { equals: input.email.trim(), mode: 'insensitive' },
        id: { not: id },
      },
      select: { id: true },
    });
    if (emailTaken) {
      throw conflict('Email is already in use by another account.');
    }
  }

  const updated = await prisma.$transaction(async (tx) => {
    const user = await tx.user.update({
      where: { id },
      data: {
        fullName: input.full_name !== undefined ? input.full_name.trim() : undefined,
        email: input.email !== undefined ? input.email.trim().toLowerCase() : undefined,
        isActive: input.is_active,
      },
      select: {
        id: true,
        email: true,
        username: true,
        fullName: true,
        isActive: true,
        createdAt: true,
        updatedAt: true,
        userRoles: {
          select: {
            role: {
              select: {
                id: true,
                name: true,
                slug: true,
                serviceId: true,
                isSystem: true,
              },
            },
          },
        },
      },
    });

    if (input.is_active === false && existing.isActive) {
      await tx.refreshToken.updateMany({
        where: { userId: id, revokedAt: null },
        data: { revokedAt: new Date() },
      });
    }

    await recordAuditLog(
      {
        actorId,
        action:
          input.is_active !== undefined && input.is_active !== existing.isActive
            ? input.is_active
              ? 'user.activated'
              : 'user.deactivated'
            : 'user.updated',
        targetType: 'user',
        targetId: id,
        metadata: {
          before: {
            email: existing.email,
            full_name: existing.fullName,
            is_active: existing.isActive,
          },
          after: {
            email: user.email,
            full_name: user.fullName,
            is_active: user.isActive,
          },
        },
        ipAddress,
      },
      tx
    );

    return user;
  });

  return serializeUserSummary(updated);
}

export async function resetUserPassword(
  id: string,
  newPassword: string,
  actorId: string,
  ipAddress: string
) {
  const entropy = validatePasswordEntropy(newPassword);
  if (!entropy.valid) {
    throw badRequest(entropy.reason || 'Password does not meet complexity requirements.');
  }

  const existing = await prisma.user.findUnique({
    where: { id },
    select: { id: true, username: true, email: true },
  });

  if (!existing) {
    throw notFound('User not found.');
  }

  const passwordHash = await hashPassword(newPassword);

  const revokedCount = await prisma.$transaction(async (tx) => {
    await tx.user.update({
      where: { id },
      data: { passwordHash },
    });

    const revoked = await tx.refreshToken.updateMany({
      where: { userId: id, revokedAt: null },
      data: { revokedAt: new Date() },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'user.password_reset',
        targetType: 'user',
        targetId: id,
        metadata: {
          before: { active_sessions_valid: true },
          after: { password_reset_by_admin: true, sessions_revoked: revoked.count },
        },
        ipAddress,
      },
      tx
    );

    return revoked.count;
  });

  return {
    success: true,
    user_id: id,
    sessions_revoked: revokedCount,
  };
}

export async function replaceUserRoles(
  id: string,
  roleIds: string[],
  actorId: string,
  ipAddress: string
) {
  const uniqueRoleIds = Array.from(new Set(roleIds));

  const user = await prisma.user.findUnique({
    where: { id },
    select: {
      id: true,
      userRoles: {
        select: {
          role: { select: { id: true, slug: true, name: true } },
        },
      },
    },
  });

  if (!user) {
    throw notFound('User not found.');
  }

  const targetRoles = await prisma.role.findMany({
    where: { id: { in: uniqueRoleIds } },
    select: { id: true, slug: true, name: true, serviceId: true, isSystem: true },
  });

  if (targetRoles.length !== uniqueRoleIds.length) {
    throw badRequest('One or more specified role_ids do not exist.');
  }

  await prisma.$transaction(async (tx) => {
    await tx.userRole.deleteMany({
      where: { userId: id },
    });

    if (uniqueRoleIds.length > 0) {
      await tx.userRole.createMany({
        data: uniqueRoleIds.map((roleId) => ({
          userId: id,
          roleId,
          assignedBy: actorId,
        })),
      });
    }

    await recordAuditLog(
      {
        actorId,
        action: 'user.roles_updated',
        targetType: 'user',
        targetId: id,
        metadata: {
          before: {
            roles: user.userRoles.map((ur) => ({ id: ur.role.id, slug: ur.role.slug })),
          },
          after: {
            roles: targetRoles.map((r) => ({ id: r.id, slug: r.slug })),
          },
        },
        ipAddress,
      },
      tx
    );
  });

  return {
    user_id: id,
    roles: targetRoles.map((r) => ({
      id: r.id,
      name: r.name,
      slug: r.slug,
      service_id: r.serviceId,
      is_system: r.isSystem,
    })),
  };
}
