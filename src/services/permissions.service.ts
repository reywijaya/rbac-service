import type { Prisma } from '@prisma/client';
import { prisma } from '../lib/prisma';
import { badRequest, conflict, forbidden, notFound } from '../lib/errors';
import { recordAuditLog } from '../lib/audit';

export async function listPermissions(filters: {
  service_id?: string;
  resource?: string;
  search?: string;
}) {
  const where: Prisma.PermissionWhereInput = {};

  if (filters.service_id) {
    where.serviceId = filters.service_id;
  }

  if (filters.resource?.trim()) {
    where.resource = { equals: filters.resource.trim(), mode: 'insensitive' };
  }

  if (filters.search?.trim()) {
    const q = filters.search.trim();
    where.OR = [
      { code: { contains: q, mode: 'insensitive' } },
      { resource: { contains: q, mode: 'insensitive' } },
      { action: { contains: q, mode: 'insensitive' } },
      { description: { contains: q, mode: 'insensitive' } },
    ];
  }

  const permissions = await prisma.permission.findMany({
    where,
    orderBy: [{ code: 'asc' }],
    include: {
      service: {
        select: { id: true, name: true, slug: true },
      },
    },
  });

  return permissions.map((p) => ({
    id: p.id,
    service_id: p.serviceId,
    service: p.service,
    resource: p.resource,
    action: p.action,
    code: p.code,
    description: p.description,
    is_system: p.isSystem,
    created_at: p.createdAt.toISOString(),
  }));
}

export async function createPermission(
  input: {
    service_id: string;
    resource: string;
    action: string;
    description?: string;
  },
  actorId: string,
  ipAddress: string
) {
  const service = await prisma.service.findUnique({
    where: { id: input.service_id },
    select: { id: true, name: true, slug: true },
  });

  if (!service) {
    throw badRequest('Referenced service_id does not exist.');
  }

  const resource = input.resource.trim().toLowerCase();
  const action = input.action.trim().toLowerCase();
  const code = `${service.slug}:${resource}:${action}`;

  const existing = await prisma.permission.findUnique({
    where: { code },
    select: { id: true },
  });

  if (existing) {
    throw conflict(`Permission "${code}" is already registered.`);
  }

  const permission = await prisma.$transaction(async (tx) => {
    const created = await tx.permission.create({
      data: {
        serviceId: service.id,
        resource,
        action,
        code,
        description: input.description?.trim() ?? '',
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
        action: 'permission.created',
        targetType: 'permission',
        targetId: created.id,
        metadata: {
          before: null,
          after: {
            code: created.code,
            service_id: created.serviceId,
            resource: created.resource,
            action: created.action,
          },
        },
        ipAddress,
      },
      tx
    );

    return created;
  });

  return {
    id: permission.id,
    service_id: permission.serviceId,
    service: permission.service,
    resource: permission.resource,
    action: permission.action,
    code: permission.code,
    description: permission.description,
    is_system: permission.isSystem,
    created_at: permission.createdAt.toISOString(),
  };
}

export async function deletePermission(id: string, actorId: string, ipAddress: string) {
  const existing = await prisma.permission.findUnique({
    where: { id },
  });

  if (!existing) {
    throw notFound('Permission not found.');
  }

  if (existing.isSystem) {
    throw forbidden('System permissions cannot be deleted.');
  }

  await prisma.$transaction(async (tx) => {
    await tx.permission.delete({
      where: { id },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'permission.deleted',
        targetType: 'permission',
        targetId: id,
        metadata: {
          before: {
            code: existing.code,
            service_id: existing.serviceId,
            resource: existing.resource,
            action: existing.action,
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
