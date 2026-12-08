import { prisma } from '../lib/prisma';
import { generateApiKeyPair } from '../lib/crypto';
import { conflict, forbidden, notFound } from '../lib/errors';
import { recordAuditLog } from '../lib/audit';

function serializeService(service: {
  id: string;
  name: string;
  slug: string;
  description: string;
  isActive: boolean;
  createdAt: Date;
  updatedAt: Date;
  _count?: { permissions: number; roles: number };
}) {
  return {
    id: service.id,
    name: service.name,
    slug: service.slug,
    description: service.description,
    is_active: service.isActive,
    has_api_key: true,
    permission_count: service._count?.permissions ?? 0,
    role_count: service._count?.roles ?? 0,
    created_at: service.createdAt.toISOString(),
    updated_at: service.updatedAt.toISOString(),
  };
}

export async function listServices() {
  const services = await prisma.service.findMany({
    orderBy: { createdAt: 'asc' },
    select: {
      id: true,
      name: true,
      slug: true,
      description: true,
      isActive: true,
      createdAt: true,
      updatedAt: true,
      _count: {
        select: { permissions: true, roles: true },
      },
    },
  });

  return services.map(serializeService);
}

export async function createService(
  input: {
    name: string;
    slug: string;
    description?: string;
  },
  actorId: string,
  ipAddress: string
) {
  const slug = input.slug.trim().toLowerCase();

  const existing = await prisma.service.findUnique({
    where: { slug },
    select: { id: true },
  });

  if (existing) {
    throw conflict(`Service with slug "${slug}" already exists.`);
  }

  const { plaintext, hash } = generateApiKeyPair();

  const created = await prisma.$transaction(async (tx) => {
    const service = await tx.service.create({
      data: {
        name: input.name.trim(),
        slug,
        description: input.description?.trim() ?? '',
        apiKeyHash: hash,
        isActive: true,
      },
      select: {
        id: true,
        name: true,
        slug: true,
        description: true,
        isActive: true,
        createdAt: true,
        updatedAt: true,
      },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'service.created',
        targetType: 'service',
        targetId: service.id,
        metadata: {
          before: null,
          after: {
            name: service.name,
            slug: service.slug,
            is_active: service.isActive,
          },
        },
        ipAddress,
      },
      tx
    );

    return service;
  });

  return {
    ...serializeService(created),
    api_key: plaintext,
  };
}

export async function updateService(
  id: string,
  input: {
    name?: string;
    description?: string;
    is_active?: boolean;
  },
  actorId: string,
  ipAddress: string
) {
  const existing = await prisma.service.findUnique({
    where: { id },
    select: {
      id: true,
      name: true,
      slug: true,
      description: true,
      isActive: true,
    },
  });

  if (!existing) {
    throw notFound('Service not found.');
  }

  if (existing.slug === 'rbac-core' && input.is_active === false) {
    throw forbidden('The core rbac-core service cannot be deactivated.');
  }

  const updated = await prisma.$transaction(async (tx) => {
    const service = await tx.service.update({
      where: { id },
      data: {
        name: input.name !== undefined ? input.name.trim() : undefined,
        description: input.description !== undefined ? input.description.trim() : undefined,
        isActive: input.is_active,
      },
      select: {
        id: true,
        name: true,
        slug: true,
        description: true,
        isActive: true,
        createdAt: true,
        updatedAt: true,
        _count: {
          select: { permissions: true, roles: true },
        },
      },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'service.updated',
        targetType: 'service',
        targetId: id,
        metadata: {
          before: {
            name: existing.name,
            description: existing.description,
            is_active: existing.isActive,
          },
          after: {
            name: service.name,
            description: service.description,
            is_active: service.isActive,
          },
        },
        ipAddress,
      },
      tx
    );

    return service;
  });

  return serializeService(updated);
}

export async function rotateServiceApiKey(id: string, actorId: string, ipAddress: string) {
  const existing = await prisma.service.findUnique({
    where: { id },
    select: { id: true, slug: true, name: true },
  });

  if (!existing) {
    throw notFound('Service not found.');
  }

  const { plaintext, hash } = generateApiKeyPair();

  await prisma.$transaction(async (tx) => {
    await tx.service.update({
      where: { id },
      data: { apiKeyHash: hash },
    });

    await recordAuditLog(
      {
        actorId,
        action: 'service.api_key_rotated',
        targetType: 'service',
        targetId: id,
        metadata: {
          before: { api_key_rotated: false },
          after: { api_key_rotated: true, service_slug: existing.slug },
        },
        ipAddress,
      },
      tx
    );
  });

  return {
    service_id: existing.id,
    slug: existing.slug,
    api_key: plaintext,
  };
}
