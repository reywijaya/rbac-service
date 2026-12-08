import { prisma } from '../lib/prisma';
import { badRequest, conflict, forbidden, notFound } from '../lib/errors';
import { recordAuditLog } from '../lib/audit';

export async function listRoles() {
  const roles = await prisma.role.findMany({
    orderBy: [{ isSystem: 'desc' }, { createdAt: 'asc' }],
    include: {
      service: {
        select: { id: true, name: true, slug: true },
      },
      _count: {
        select: {
          rolePermissions: true,
          userRoles: true,
        },
      },
    },
  });

  return roles.map((r) => ({
    id: r.id,
    name: r.name,
    slug: r.slug,
    description: r.description,
    service_id: r.serviceId,
    service: r.service,
    is_system: r.isSystem,
    permission_count: r._count.rolePermissions,
    user_count: r._count.userRoles,
    created_at: r.createdAt.toISOString(),
    updated_at: r.updatedAt.toISOString(),
  }));
}

export async function createRole(
  input: {
    name: string;
    slug: string;
    description?: string;
    service_id?: string | null;
  },
  actorId: string,
  ipAddress: string
) {
  const serviceId = input.service_id ?? null;

  if (serviceId) {
    const service = await prisma.service.findUnique({
      where: { id: serviceId },
      select: { id: true },
    });
    if (!service) {
      throw badRequest('Referenced service_id does not exist.');
    }
  }

  const existing = await prisma.role.findFirst({
    where: {
      slug: input.slug,
      serviceId,
    },
    select: { id: true },
  });

  if (existing) {
    throw conflict(`Role with slug "${input.slug}" already exists in this scope.`);
  }

  const created = await prisma.$transaction(async (tx) => {
    const role = await tx.role.create({
      data: {
        name: input.name.trim(),
        slug: input.slug.trim(),
        description: input.description?.trim() ?? '',
        serviceId,
        isSystem: false,
      },
      include: {
        service: {
          select: { id: true, name: true, slug: true },
        },
      },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'role.created',
        targetType: 'role',
        targetId: role.id,
        metadata: {
          before: null,
          after: {
            name: role.name,
            slug: role.slug,
            description: role.description,
            service_id: role.serviceId,
          },
        },
        ipAddress,
      },
      tx
    );

    return role;
  });

  return {
    id: created.id,
    name: created.name,
    slug: created.slug,
    description: created.description,
    service_id: created.serviceId,
    service: created.service,
    is_system: created.isSystem,
    permission_count: 0,
    user_count: 0,
    created_at: created.createdAt.toISOString(),
    updated_at: created.updatedAt.toISOString(),
  };
}

export async function getRoleById(id: string) {
  const role = await prisma.role.findUnique({
    where: { id },
    include: {
      service: {
        select: { id: true, name: true, slug: true },
      },
      rolePermissions: {
        include: {
          permission: {
            include: {
              service: {
                select: { id: true, name: true, slug: true },
              },
            },
          },
        },
      },
    },
  });

  if (!role) {
    throw notFound('Role not found.');
  }

  return {
    id: role.id,
    name: role.name,
    slug: role.slug,
    description: role.description,
    service_id: role.serviceId,
    service: role.service,
    is_system: role.isSystem,
    created_at: role.createdAt.toISOString(),
    updated_at: role.updatedAt.toISOString(),
    permissions: role.rolePermissions.map((rp) => ({
      id: rp.permission.id,
      service_id: rp.permission.serviceId,
      service: rp.permission.service,
      resource: rp.permission.resource,
      action: rp.permission.action,
      code: rp.permission.code,
      description: rp.permission.description,
      is_system: rp.permission.isSystem,
      assigned_at: rp.assignedAt.toISOString(),
    })),
  };
}

export async function updateRole(
  id: string,
  input: {
    name?: string;
    slug?: string;
    description?: string;
  },
  actorId: string,
  ipAddress: string
) {
  const existing = await prisma.role.findUnique({
    where: { id },
  });

  if (!existing) {
    throw notFound('Role not found.');
  }

  if (input.slug !== undefined && existing.isSystem) {
    throw badRequest('Cannot update slug on a system role.');
  }

  if (input.slug !== undefined && input.slug !== existing.slug) {
    const duplicate = await prisma.role.findFirst({
      where: {
        slug: input.slug,
        serviceId: existing.serviceId,
        id: { not: id },
      },
      select: { id: true },
    });
    if (duplicate) {
      throw conflict(`Role with slug "${input.slug}" already exists in this scope.`);
    }
  }

  const updated = await prisma.$transaction(async (tx) => {
    const role = await tx.role.update({
      where: { id },
      data: {
        name: input.name !== undefined ? input.name.trim() : undefined,
        slug: input.slug !== undefined ? input.slug.trim() : undefined,
        description: input.description !== undefined ? input.description.trim() : undefined,
      },
      include: {
        service: {
          select: { id: true, name: true, slug: true },
        },
        _count: {
          select: { rolePermissions: true, userRoles: true },
        },
      },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'role.updated',
        targetType: 'role',
        targetId: id,
        metadata: {
          before: {
            name: existing.name,
            slug: existing.slug,
            description: existing.description,
          },
          after: {
            name: role.name,
            slug: role.slug,
            description: role.description,
          },
        },
        ipAddress,
      },
      tx
    );

    return role;
  });

  return {
    id: updated.id,
    name: updated.name,
    slug: updated.slug,
    description: updated.description,
    service_id: updated.serviceId,
    service: updated.service,
    is_system: updated.isSystem,
    permission_count: updated._count.rolePermissions,
    user_count: updated._count.userRoles,
    created_at: updated.createdAt.toISOString(),
    updated_at: updated.updatedAt.toISOString(),
  };
}

export async function deleteRole(id: string, actorId: string, ipAddress: string) {
  const existing = await prisma.role.findUnique({
    where: { id },
  });

  if (!existing) {
    throw notFound('Role not found.');
  }

  if (existing.isSystem) {
    throw forbidden('System roles cannot be deleted.');
  }

  await prisma.$transaction(async (tx) => {
    await tx.role.delete({
      where: { id },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'role.deleted',
        targetType: 'role',
        targetId: id,
        metadata: {
          before: {
            name: existing.name,
            slug: existing.slug,
            service_id: existing.serviceId,
          },
          after: null,
        },
        ipAddress,
      },
      tx
    );
  });

  return { success: true, deleted_id: id };
}

export async function replaceRolePermissions(
  id: string,
  permissionIds: string[],
  actorId: string,
  ipAddress: string
) {
  const uniquePermissionIds = Array.from(new Set(permissionIds));

  const role = await prisma.role.findUnique({
    where: { id },
    include: {
      rolePermissions: {
        include: {
          permission: {
            select: { id: true, code: true },
          },
        },
      },
    },
  });

  if (!role) {
    throw notFound('Role not found.');
  }

  if (role.slug === 'super_admin') {
    throw forbidden('Permissions attached to super_admin are protected and cannot be modified.');
  }

  const targetPermissions = await prisma.permission.findMany({
    where: { id: { in: uniquePermissionIds } },
    include: {
      service: {
        select: { id: true, name: true, slug: true },
      },
    },
  });

  if (targetPermissions.length !== uniquePermissionIds.length) {
    throw badRequest('One or more specified permission_ids do not exist.');
  }

  await prisma.$transaction(async (tx) => {
    await tx.rolePermission.deleteMany({
      where: { roleId: id },
    });

    if (uniquePermissionIds.length > 0) {
      await tx.rolePermission.createMany({
        data: uniquePermissionIds.map((permissionId) => ({
          roleId: id,
          permissionId,
        })),
      });
    }

    await recordAuditLog(
      {
        actorId,
        action: 'role.permissions_updated',
        targetType: 'role',
        targetId: id,
        metadata: {
          before: {
            permissions: role.rolePermissions.map((rp) => rp.permission.code).sort(),
          },
          after: {
            permissions: targetPermissions.map((p) => p.code).sort(),
          },
        },
        ipAddress,
      },
      tx
    );
  });

  return {
    role_id: id,
    permissions: targetPermissions.map((p) => ({
      id: p.id,
      service_id: p.serviceId,
      service: p.service,
      resource: p.resource,
      action: p.action,
      code: p.code,
      description: p.description,
      is_system: p.isSystem,
    })),
  };
}
