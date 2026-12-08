import { PrismaClient } from '@prisma/client';
import { hashPassword, sha256, generateApiKeyPair } from '../src/lib/crypto';

const prisma = new PrismaClient();

const CORE_PERMISSIONS = [
  { resource: 'users', action: 'read', code: 'rbac:users:read', description: 'Read user accounts and assigned roles' },
  { resource: 'users', action: 'write', code: 'rbac:users:write', description: 'Create, update, toggle status, reset password, and assign user roles' },
  { resource: 'roles', action: 'manage', code: 'rbac:roles:manage', description: 'Manage roles and permission bindings' },
  { resource: 'services', action: 'manage', code: 'rbac:services:manage', description: 'Register downstream services and rotate API keys' },
  { resource: 'audit', action: 'read', code: 'rbac:audit:read', description: 'View centralized audit logs' },
  { resource: 'admin', action: 'access', code: 'rbac:admin:access', description: 'Access the centralized RBAC Admin Web UI' },
] as const;

const ORDERS_PERMISSIONS = [
  { resource: 'order', action: 'read', code: 'orders:order:read', description: 'Read orders in orders-service' },
  { resource: 'order', action: 'write', code: 'orders:order:write', description: 'Create and modify orders in orders-service' },
] as const;

export async function seedDatabase(client: PrismaClient = prisma) {
  const coreApiKeyPlain = process.env.SEED_CORE_API_KEY || generateApiKeyPair().plaintext;
  const ordersApiKeyPlain = process.env.SEED_ORDERS_API_KEY || generateApiKeyPair().plaintext;
  const adminPassword = process.env.SEED_ADMIN_PASSWORD || 'Admin@123456!';

  // 1. Upsert rbac-core service
  const rbacCoreService = await client.service.upsert({
    where: { slug: 'rbac-core' },
    update: {
      name: 'RBAC Core',
      description: 'Core centralized RBAC identity & authorization service',
      isActive: true,
    },
    create: {
      name: 'RBAC Core',
      slug: 'rbac-core',
      description: 'Core centralized RBAC identity & authorization service',
      apiKeyHash: sha256(coreApiKeyPlain),
      isActive: true,
    },
  });

  // 2. Upsert core permissions
  const corePermissionRecords = [];
  for (const perm of CORE_PERMISSIONS) {
    const record = await client.permission.upsert({
      where: { code: perm.code },
      update: {
        description: perm.description,
        isSystem: true,
      },
      create: {
        serviceId: rbacCoreService.id,
        resource: perm.resource,
        action: perm.action,
        code: perm.code,
        description: perm.description,
        isSystem: true,
      },
    });
    corePermissionRecords.push(record);
  }

  // 3. Find or create global super_admin role (serviceId = null)
  let superAdminRole = await client.role.findFirst({
    where: { slug: 'super_admin', serviceId: null },
  });

  if (!superAdminRole) {
    superAdminRole = await client.role.create({
      data: {
        name: 'Super Administrator',
        slug: 'super_admin',
        description: 'System-wide administrative role with full RBAC privileges',
        serviceId: null,
        isSystem: true,
      },
    });
  } else if (!superAdminRole.isSystem) {
    superAdminRole = await client.role.update({
      where: { id: superAdminRole.id },
      data: { isSystem: true },
    });
  }

  // 4. Map super_admin to all core permissions
  for (const perm of corePermissionRecords) {
    await client.rolePermission.upsert({
      where: {
        roleId_permissionId: {
          roleId: superAdminRole.id,
          permissionId: perm.id,
        },
      },
      update: {},
      create: {
        roleId: superAdminRole.id,
        permissionId: perm.id,
      },
    });
  }

  // 5. Upsert Super Admin User
  const existingAdmin = await client.user.findUnique({
    where: { email: 'admin@example.com' },
  });

  const adminUser = existingAdmin
    ? existingAdmin
    : await client.user.create({
        data: {
          email: 'admin@example.com',
          username: 'admin',
          fullName: 'System Administrator',
          passwordHash: await hashPassword(adminPassword),
          isActive: true,
        },
      });

  await client.userRole.upsert({
    where: {
      userId_roleId: {
        userId: adminUser.id,
        roleId: superAdminRole.id,
      },
    },
    update: {},
    create: {
      userId: adminUser.id,
      roleId: superAdminRole.id,
      assignedBy: adminUser.id,
    },
  });

  // 6. Example Downstream Service: orders-service
  const ordersService = await client.service.upsert({
    where: { slug: 'orders-service' },
    update: {
      name: 'Orders Service',
      description: 'Downstream order processing microservice',
      isActive: true,
    },
    create: {
      name: 'Orders Service',
      slug: 'orders-service',
      description: 'Downstream order processing microservice',
      apiKeyHash: sha256(ordersApiKeyPlain),
      isActive: true,
    },
  });

  const orderPermissionRecords = [];
  for (const perm of ORDERS_PERMISSIONS) {
    const record = await client.permission.upsert({
      where: { code: perm.code },
      update: {
        description: perm.description,
      },
      create: {
        serviceId: ordersService.id,
        resource: perm.resource,
        action: perm.action,
        code: perm.code,
        description: perm.description,
        isSystem: false,
      },
    });
    orderPermissionRecords.push(record);
  }

  const orderOperatorRole = await client.role.upsert({
    where: {
      slug_serviceId: {
        slug: 'order_operator',
        serviceId: ordersService.id,
      },
    },
    update: {
      name: 'Order Operator',
      description: 'Operator role for reading and managing downstream orders',
    },
    create: {
      name: 'Order Operator',
      slug: 'order_operator',
      description: 'Operator role for reading and managing downstream orders',
      serviceId: ordersService.id,
      isSystem: false,
    },
  });

  for (const perm of orderPermissionRecords) {
    await client.rolePermission.upsert({
      where: {
        roleId_permissionId: {
          roleId: orderOperatorRole.id,
          permissionId: perm.id,
        },
      },
      update: {},
      create: {
        roleId: orderOperatorRole.id,
        permissionId: perm.id,
      },
    });
  }

  return {
    rbacCoreService,
    superAdminRole,
    adminUser,
    ordersService,
    orderOperatorRole,
  };
}

if (import.meta.main) {
  seedDatabase()
    .then((result) => {
      console.log('Seed completed successfully:', {
        adminEmail: result.adminUser.email,
        superAdminRole: result.superAdminRole.slug,
        services: [result.rbacCoreService.slug, result.ordersService.slug],
      });
    })
    .catch((err) => {
      console.error('Seed failed:', err);
      process.exit(1);
    })
    .finally(async () => {
      await prisma.$disconnect();
    });
}
