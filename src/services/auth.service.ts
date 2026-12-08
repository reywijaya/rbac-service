import { prisma } from '../lib/prisma';
import { generateRefreshTokenPair, sha256, verifyPassword } from '../lib/crypto';
import { badRequest, forbidden, tooManyRequests, unauthorized } from '../lib/errors';
import { recordAuditLog } from '../lib/audit';
import {
  checkLoginRateLimit,
  clearFailedLoginAttempts,
  recordFailedLoginAttempt,
} from '../lib/rate-limit';
import {
  ACCESS_TOKEN_TTL_SECONDS,
  REFRESH_TOKEN_TTL_DAYS,
  signAccessToken,
} from '../plugins/jwt';

function extractRolesAndPermissions(
  userRoles: Array<{
    role: {
      slug: string;
      rolePermissions: Array<{ permission: { code: string } }>;
    };
  }>
): { roles: string[]; permissions: string[] } {
  const roles = new Set<string>();
  const permissions = new Set<string>();

  for (const ur of userRoles) {
    roles.add(ur.role.slug);
    for (const rp of ur.role.rolePermissions) {
      permissions.add(rp.permission.code);
    }
  }

  return {
    roles: Array.from(roles),
    permissions: Array.from(permissions),
  };
}

function serializeAuthUser(user: {
  id: string;
  email: string;
  username: string;
  fullName: string;
  isActive: boolean;
  createdAt: Date;
  updatedAt: Date;
}) {
  return {
    id: user.id,
    email: user.email,
    username: user.username,
    full_name: user.fullName,
    is_active: user.isActive,
    created_at: user.createdAt.toISOString(),
    updated_at: user.updatedAt.toISOString(),
  };
}

export async function loginUser(
  rawIdentifier: string,
  password: string,
  ipAddress: string
) {
  const identifier = rawIdentifier.trim();
  if (!identifier) {
    throw badRequest('Username or email identifier is required.');
  }

  const rateStatus = checkLoginRateLimit(ipAddress, identifier);
  if (!rateStatus.allowed) {
    throw tooManyRequests(
      `Too many failed login attempts. Try again in ${rateStatus.retryAfterSeconds} seconds.`,
      rateStatus.retryAfterSeconds
    );
  }

  const user = await prisma.user.findFirst({
    where: {
      OR: [
        { email: { equals: identifier, mode: 'insensitive' } },
        { username: { equals: identifier, mode: 'insensitive' } },
      ],
    },
    include: {
      userRoles: {
        include: {
          role: {
            include: {
              rolePermissions: {
                include: {
                  permission: true,
                },
              },
            },
          },
        },
      },
    },
  });

  if (!user || !(await verifyPassword(password, user.passwordHash))) {
    recordFailedLoginAttempt(ipAddress, identifier);
    await recordAuditLog({
      actorId: user?.id ?? null,
      action: 'auth.login_failed',
      targetType: 'user',
      targetId: user?.id ?? identifier,
      metadata: { identifier, reason: 'invalid_credentials' },
      ipAddress,
    });
    throw unauthorized('Invalid username/email or password.');
  }

  if (!user.isActive) {
    await recordAuditLog({
      actorId: user.id,
      action: 'auth.login_blocked_inactive',
      targetType: 'user',
      targetId: user.id,
      metadata: { identifier, reason: 'inactive_account' },
      ipAddress,
    });
    throw forbidden('User account is inactive.');
  }

  clearFailedLoginAttempts(ipAddress, identifier);

  const { roles, permissions } = extractRolesAndPermissions(user.userRoles);
  const accessToken = await signAccessToken({
    sub: user.id,
    email: user.email,
    username: user.username,
    full_name: user.fullName,
    roles,
    permissions,
  });

  const refreshPair = generateRefreshTokenPair();
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);

  await prisma.$transaction(async (tx) => {
    await tx.refreshToken.create({
      data: {
        userId: user.id,
        tokenHash: refreshPair.hash,
        expiresAt,
      },
    });

    await recordAuditLog(
      {
        actorId: user.id,
        action: 'auth.login',
        targetType: 'user',
        targetId: user.id,
        metadata: { identifier, roles },
        ipAddress,
      },
      tx
    );
  });

  return {
    access_token: accessToken,
    refresh_token: refreshPair.plaintext,
    token_type: 'Bearer',
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    user: serializeAuthUser(user),
    roles,
    permissions,
  };
}

export async function refreshSession(refreshToken: string, ipAddress: string) {
  const tokenHash = sha256(refreshToken);

  const existingToken = await prisma.refreshToken.findUnique({
    where: { tokenHash },
    include: {
      user: {
        include: {
          userRoles: {
            include: {
              role: {
                include: {
                  rolePermissions: {
                    include: {
                      permission: true,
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

  if (!existingToken) {
    throw unauthorized('Invalid refresh token.');
  }

  if (existingToken.revokedAt) {
    // Reuse detection: revoke all active sessions for this user
    await prisma.refreshToken.updateMany({
      where: { userId: existingToken.userId, revokedAt: null },
      data: { revokedAt: new Date() },
    });
    await recordAuditLog({
      actorId: existingToken.userId,
      action: 'auth.refresh_token_reuse_detected',
      targetType: 'user',
      targetId: existingToken.userId,
      metadata: { reason: 'revoked_token_reused' },
      ipAddress,
    });
    throw unauthorized('Refresh token has already been revoked.');
  }

  if (existingToken.expiresAt.getTime() <= Date.now()) {
    throw unauthorized('Refresh token has expired.');
  }

  if (!existingToken.user.isActive) {
    throw forbidden('User account is inactive.');
  }

  const { roles, permissions } = extractRolesAndPermissions(existingToken.user.userRoles);
  const accessToken = await signAccessToken({
    sub: existingToken.user.id,
    email: existingToken.user.email,
    username: existingToken.user.username,
    full_name: existingToken.user.fullName,
    roles,
    permissions,
  });

  const nextRefreshPair = generateRefreshTokenPair();
  const nextExpiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);

  await prisma.$transaction(async (tx) => {
    await tx.refreshToken.update({
      where: { id: existingToken.id },
      data: {
        revokedAt: new Date(),
        replacedByHash: nextRefreshPair.hash,
      },
    });

    await tx.refreshToken.create({
      data: {
        userId: existingToken.user.id,
        tokenHash: nextRefreshPair.hash,
        expiresAt: nextExpiresAt,
      },
    });
  });

  return {
    access_token: accessToken,
    refresh_token: nextRefreshPair.plaintext,
    token_type: 'Bearer',
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    user: serializeAuthUser(existingToken.user),
    roles,
    permissions,
  };
}

export async function logoutSession(
  userId: string,
  refreshToken: string | undefined,
  ipAddress: string
): Promise<{ success: boolean }> {
  if (refreshToken) {
    const tokenHash = sha256(refreshToken);
    await prisma.refreshToken.updateMany({
      where: { userId, tokenHash, revokedAt: null },
      data: { revokedAt: new Date() },
    });
  } else {
    await prisma.refreshToken.updateMany({
      where: { userId, revokedAt: null },
      data: { revokedAt: new Date() },
    });
  }

  await recordAuditLog({
    actorId: userId,
    action: 'auth.logout',
    targetType: 'user',
    targetId: userId,
    metadata: { scope: refreshToken ? 'single_session' : 'all_sessions' },
    ipAddress,
  });

  return { success: true };
}
