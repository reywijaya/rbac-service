import { beforeAll, afterAll, describe, expect, it } from 'bun:test';
import { createApp } from '../src/app';
import { prisma } from '../src/lib/prisma';
import { resetRateLimitStore } from '../src/lib/rate-limit';
import { seedDatabase } from '../prisma/seed';

const app = createApp();

async function requestJson(
  path: string,
  options: RequestInit = {}
): Promise<{ status: number; body: any; headers: Headers }> {
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const req = new Request(`http://localhost${path}`, {
    ...options,
    headers,
  });
  const res = await app.handle(req);
  const text = await res.text();
  let body: any = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = text;
  }
  return { status: res.status, body, headers: res.headers };
}

describe('Centralized RBAC Service Integration Suite', () => {
  const adminPassword = process.env.SEED_ADMIN_PASSWORD || 'Admin@123456!';
  let adminAccessToken = '';
  let adminRefreshToken = '';
  let superAdminRoleId = '';
  let orderOperatorRoleId = '';
  let createdUserId = '';
  let createdServiceApiKey = '';
  let createdServiceId = '';

  beforeAll(async () => {
    resetRateLimitStore();
    const seeded = await seedDatabase(prisma);
    superAdminRoleId = seeded.superAdminRole.id;
    orderOperatorRoleId = seeded.orderOperatorRole.id;
  });

  afterAll(async () => {
    if (createdUserId) {
      await prisma.user.deleteMany({ where: { id: createdUserId } });
    }
    if (createdServiceId) {
      await prisma.service.deleteMany({ where: { id: createdServiceId } });
    }
    await prisma.$disconnect();
  });

  it('authenticates seeded super_admin and introspects /api/v1/auth/me', async () => {
    const loginRes = await requestJson('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        identifier: 'admin@example.com',
        password: adminPassword,
      }),
    });

    expect(loginRes.status).toBe(200);
    expect(loginRes.body.access_token).toBeString();
    expect(loginRes.body.refresh_token).toBeString();
    expect(loginRes.body.user.password_hash).toBeUndefined();
    expect(loginRes.body.roles).toContain('super_admin');
    expect(loginRes.body.permissions).toContain('rbac:admin:access');

    adminAccessToken = loginRes.body.access_token;
    adminRefreshToken = loginRes.body.refresh_token;

    const meRes = await requestJson('/api/v1/auth/me', {
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    expect(meRes.status).toBe(200);
    expect(meRes.body.roles).toContain('super_admin');
    expect(meRes.body.permissions).toContain('rbac:users:write');
  });

  it('rotates refresh token and rejects reuse of old refresh token', async () => {
    const refreshRes = await requestJson('/api/v1/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({ refresh_token: adminRefreshToken }),
    });

    expect(refreshRes.status).toBe(200);
    expect(refreshRes.body.access_token).toBeString();
    expect(refreshRes.body.refresh_token).toBeString();
    expect(refreshRes.body.refresh_token).not.toBe(adminRefreshToken);

    const oldToken = adminRefreshToken;
    adminAccessToken = refreshRes.body.access_token;
    adminRefreshToken = refreshRes.body.refresh_token;

    // Reusing the rotated token must fail
    const reuseRes = await requestJson('/api/v1/auth/refresh', {
      method: 'POST',
      body: JSON.stringify({ refresh_token: oldToken }),
    });
    expect(reuseRes.status).toBe(401);

    // Re-login after reuse detection revoked active sessions
    const relogin = await requestJson('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ identifier: 'admin', password: adminPassword }),
    });
    expect(relogin.status).toBe(200);
    adminAccessToken = relogin.body.access_token;
    adminRefreshToken = relogin.body.refresh_token;
  });

  it('protects super_admin system role from deletion (403), slug mutation (400), and permission mutation (403)', async () => {
    const deleteRes = await requestJson(`/api/v1/roles/${superAdminRoleId}`, {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    expect(deleteRes.status).toBe(403);

    const slugPatchRes = await requestJson(`/api/v1/roles/${superAdminRoleId}`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${adminAccessToken}` },
      body: JSON.stringify({ slug: 'renamed_admin' }),
    });
    expect(slugPatchRes.status).toBe(400);

    const permPutRes = await requestJson(`/api/v1/roles/${superAdminRoleId}/permissions`, {
      method: 'PUT',
      headers: { Authorization: `Bearer ${adminAccessToken}` },
      body: JSON.stringify({ permission_ids: [] }),
    });
    expect(permPutRes.status).toBe(403);
  });

  it('registers downstream service, evaluates X-API-Key authz checks, and enforces inactive user denial', async () => {
    const uniqueSuffix = Date.now();
    const svcRes = await requestJson('/api/v1/services', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${adminAccessToken}`,
        'x-forwarded-for': '10.20.30.40',
      },
      body: JSON.stringify({
        name: `Test Billing ${uniqueSuffix}`,
        slug: `test-billing-${uniqueSuffix}`,
        description: 'Integration test downstream service',
      }),
    });

    expect(svcRes.status).toBe(201);
    expect(svcRes.body.api_key).toBeString();
    expect(svcRes.body.api_key_hash).toBeUndefined();
    createdServiceId = svcRes.body.id;
    createdServiceApiKey = svcRes.body.api_key;

    // Create a test user assigned the seeded order_operator role
    const userRes = await requestJson('/api/v1/users', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${adminAccessToken}`,
        'x-forwarded-for': '10.20.30.40',
      },
      body: JSON.stringify({
        email: `operator-${uniqueSuffix}@example.com`,
        username: `operator_${uniqueSuffix}`,
        full_name: 'Order Operator User',
        password: 'OperatorPass!123',
        role_ids: [orderOperatorRoleId],
      }),
    });

    expect(userRes.status).toBe(201);
    expect(userRes.body.password_hash).toBeUndefined();
    createdUserId = userRes.body.id;

    // Downstream X-API-Key check for assigned permission -> allowed: true
    const allowedCheck = await requestJson('/api/v1/authz/check', {
      method: 'POST',
      headers: { 'X-API-Key': createdServiceApiKey },
      body: JSON.stringify({
        user_id: createdUserId,
        permission: 'orders:order:read',
      }),
    });
    expect(allowedCheck.status).toBe(200);
    expect(allowedCheck.body.allowed).toBe(true);
    expect(allowedCheck.body.matched_roles).toContain('order_operator');

    // Downstream X-API-Key check for unassigned permission -> allowed: false
    const deniedCheck = await requestJson('/api/v1/authz/check', {
      method: 'POST',
      headers: { 'X-API-Key': createdServiceApiKey },
      body: JSON.stringify({
        user_id: createdUserId,
        permission: 'rbac:users:write',
      }),
    });
    expect(deniedCheck.status).toBe(200);
    expect(deniedCheck.body.allowed).toBe(false);

    // Batch check
    const batchCheck = await requestJson('/api/v1/authz/batch-check', {
      method: 'POST',
      headers: { 'X-API-Key': createdServiceApiKey },
      body: JSON.stringify({
        user_id: createdUserId,
        permissions: ['orders:order:read', 'orders:order:write', 'rbac:roles:manage'],
      }),
    });
    expect(batchCheck.status).toBe(200);
    expect(batchCheck.body.results['orders:order:read'].allowed).toBe(true);
    expect(batchCheck.body.results['orders:order:write'].allowed).toBe(true);
    expect(batchCheck.body.results['rbac:roles:manage'].allowed).toBe(false);

    // Deactivate user -> /authz/check MUST immediately return allowed: false
    const deactivateRes = await requestJson(`/api/v1/users/${createdUserId}`, {
      method: 'PATCH',
      headers: {
        Authorization: `Bearer ${adminAccessToken}`,
        'x-forwarded-for': '10.20.30.40',
      },
      body: JSON.stringify({ is_active: false }),
    });
    expect(deactivateRes.status).toBe(200);
    expect(deactivateRes.body.is_active).toBe(false);

    const inactiveAuthzCheck = await requestJson('/api/v1/authz/check', {
      method: 'POST',
      headers: { 'X-API-Key': createdServiceApiKey },
      body: JSON.stringify({
        user_id: createdUserId,
        permission: 'orders:order:read',
      }),
    });
    expect(inactiveAuthzCheck.status).toBe(200);
    expect(inactiveAuthzCheck.body.allowed).toBe(false);
    expect(inactiveAuthzCheck.body.reason).toBe('User is inactive or missing required permission.');

    // Inactive user cannot log in (403 Forbidden)
    const inactiveLogin = await requestJson('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({
        identifier: `operator_${uniqueSuffix}`,
        password: 'OperatorPass!123',
      }),
    });
    expect(inactiveLogin.status).toBe(403);

    // Rotate service API key -> old key rejected, new key accepted
    const rotateRes = await requestJson(`/api/v1/services/${createdServiceId}/rotate-key`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    expect(rotateRes.status).toBe(200);
    expect(rotateRes.body.api_key).not.toBe(createdServiceApiKey);

    const oldKeyRes = await requestJson('/api/v1/authz/check', {
      method: 'POST',
      headers: { 'X-API-Key': createdServiceApiKey },
      body: JSON.stringify({ user_id: createdUserId, permission: 'orders:order:read' }),
    });
    expect(oldKeyRes.status).toBe(401);

    const newKeyRes = await requestJson('/api/v1/authz/check', {
      method: 'POST',
      headers: { 'X-API-Key': rotateRes.body.api_key },
      body: JSON.stringify({ user_id: createdUserId, permission: 'orders:order:read' }),
    });
    expect(newKeyRes.status).toBe(200);
  });

  it('records immutable audit logs with actor, IP, and before/after diffs', async () => {
    const auditRes = await requestJson(`/api/v1/audit-logs?action=user.deactivated&limit=10`, {
      headers: { Authorization: `Bearer ${adminAccessToken}` },
    });
    expect(auditRes.status).toBe(200);
    const matching = auditRes.body.data.find((entry: any) => entry.target_id === createdUserId);
    expect(matching).toBeDefined();
    expect(matching.ip_address).toBe('10.20.30.40');
    expect(matching.actor_id).toBeString();
    expect(matching.metadata.before.is_active).toBe(true);
    expect(matching.metadata.after.is_active).toBe(false);
  });

  it('enforces brute-force rate limit after 5 failed login attempts', async () => {
    resetRateLimitStore();
    for (let i = 0; i < 5; i++) {
      const res = await requestJson('/api/v1/auth/login', {
        method: 'POST',
        headers: { 'x-forwarded-for': '203.0.113.99' },
        body: JSON.stringify({
          identifier: 'admin@example.com',
          password: 'WrongPassword!999',
        }),
      });
      expect(res.status).toBe(401);
    }

    const blocked = await requestJson('/api/v1/auth/login', {
      method: 'POST',
      headers: { 'x-forwarded-for': '203.0.113.99' },
      body: JSON.stringify({
        identifier: 'admin@example.com',
        password: adminPassword,
      }),
    });
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get('retry-after')).toBeTruthy();
  });
});
