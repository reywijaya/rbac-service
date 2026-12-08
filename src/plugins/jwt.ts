import { SignJWT, jwtVerify, type JWTPayload } from 'jose';

export interface AccessTokenClaims extends JWTPayload {
  sub: string;
  email: string;
  username: string;
  full_name: string;
  roles: string[];
  permissions: string[];
  token_type: 'access';
}

const DEFAULT_DEV_SECRET = 'rbac-dev-only-jwt-secret-change-me-in-production-32bytes';

function getJwtSecretKey(): Uint8Array {
  const secret = process.env.JWT_ACCESS_SECRET;
  if (!secret || secret.length < 32) {
    if (process.env.NODE_ENV === 'production') {
      throw new Error('JWT_ACCESS_SECRET must be set to a string of at least 32 characters in production.');
    }
    return new TextEncoder().encode(DEFAULT_DEV_SECRET);
  }
  return new TextEncoder().encode(secret);
}

const ISSUER = process.env.JWT_ISSUER || 'rbac-service';
const AUDIENCE = process.env.JWT_AUDIENCE || 'rbac-ecosystem';

export const ACCESS_TOKEN_TTL_SECONDS = 15 * 60; // 15 minutes
export const REFRESH_TOKEN_TTL_DAYS = 7;

export async function signAccessToken(payload: Omit<AccessTokenClaims, 'iss' | 'aud' | 'iat' | 'exp' | 'token_type'>): Promise<string> {
  return new SignJWT({
    ...payload,
    token_type: 'access',
  })
    .setProtectedHeader({ alg: 'HS256', typ: 'JWT' })
    .setSubject(payload.sub)
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt()
    .setExpirationTime(`${ACCESS_TOKEN_TTL_SECONDS}s`)
    .sign(getJwtSecretKey());
}

export async function verifyAccessToken(token: string): Promise<AccessTokenClaims> {
  const { payload } = await jwtVerify(token, getJwtSecretKey(), {
    issuer: ISSUER,
    audience: AUDIENCE,
  });

  if (payload.token_type !== 'access' || typeof payload.sub !== 'string') {
    throw new Error('Invalid access token claims.');
  }

  return payload as AccessTokenClaims;
}
