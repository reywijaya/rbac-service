import type { Prisma } from '@prisma/client';
import { prisma } from '../lib/prisma';
import { badRequest } from '../lib/errors';

export async function listAuditLogs(params: {
  page?: number;
  limit?: number;
  actor_id?: string;
  action?: string;
  target_type?: string;
  startDate?: string;
  endDate?: string;
}) {
  const page = params.page ?? 1;
  const limit = params.limit ?? 20;
  const skip = (page - 1) * limit;

  const where: Prisma.AuditLogWhereInput = {};

  if (params.actor_id) {
    where.actorId = params.actor_id;
  }

  if (params.action?.trim()) {
    where.action = { contains: params.action.trim(), mode: 'insensitive' };
  }

  if (params.target_type?.trim()) {
    where.targetType = { equals: params.target_type.trim(), mode: 'insensitive' };
  }

  if (params.startDate || params.endDate) {
    const createdAt: Prisma.DateTimeFilter = {};
    if (params.startDate) {
      const start = new Date(params.startDate);
      if (Number.isNaN(start.getTime())) {
        throw badRequest('Invalid startDate format.');
      }
      createdAt.gte = start;
    }
    if (params.endDate) {
      const end = new Date(params.endDate);
      if (Number.isNaN(end.getTime())) {
        throw badRequest('Invalid endDate format.');
      }
      createdAt.lte = end;
    }
    where.createdAt = createdAt;
  }

  const [total, logs] = await Promise.all([
    prisma.auditLog.count({ where }),
    prisma.auditLog.findMany({
      where,
      skip,
      take: limit,
      orderBy: { createdAt: 'desc' },
      include: {
        actor: {
          select: {
            id: true,
            email: true,
            username: true,
            fullName: true,
          },
        },
      },
    }),
  ]);

  return {
    data: logs.map((log) => ({
      id: log.id,
      actor_id: log.actorId,
      actor: log.actor
        ? {
            id: log.actor.id,
            email: log.actor.email,
            username: log.actor.username,
            full_name: log.actor.fullName,
          }
        : null,
      action: log.action,
      target_type: log.targetType,
      target_id: log.targetId,
      metadata: log.metadata,
      ip_address: log.ipAddress,
      created_at: log.createdAt.toISOString(),
    })),
    meta: {
      page,
      limit,
      total,
      total_pages: Math.max(1, Math.ceil(total / limit)),
    },
  };
}
