import { createHash, randomBytes } from 'node:crypto';

/**
 * Hashes a plaintext password using Argon2id (m=65536 KiB, t=3).
 */
export async function hashPassword(password: string): Promise<string> {
  return Bun.password.hash(password, {
    algorithm: 'argon2id',
    memoryCost: 65536,
    timeCost: 3,
  });
}

/**
 * Verifies a plaintext password against a stored Argon2id hash.
 */
export async function verifyPassword(password: string, hash: string): Promise<boolean> {
  return Bun.password.verify(password, hash);
}

/**
 * Validates password entropy (minimum 8 chars, uppercase, lowercase, digit or special character).
 */
export function validatePasswordEntropy(password: string): { valid: boolean; reason?: string } {
  if (password.length < 8) {
    return { valid: false, reason: 'Password must be at least 8 characters long.' };
  }
  if (!/[A-Z]/.test(password)) {
    return { valid: false, reason: 'Password must include at least one uppercase letter.' };
  }
  if (!/[a-z]/.test(password)) {
    return { valid: false, reason: 'Password must include at least one lowercase letter.' };
  }
  if (!/[0-9!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(password)) {
    return { valid: false, reason: 'Password must include at least one number or special character.' };
  }
  return { valid: true };
}

/**
 * Generates a high-entropy 32-byte hex API key and its SHA-256 hash.
 */
export function generateApiKeyPair(): { plaintext: string; hash: string } {
  const plaintext = randomBytes(32).toString('hex');
  const hash = sha256(plaintext);
  return { plaintext, hash };
}

/**
 * Generates a high-entropy refresh token and its SHA-256 hash.
 */
export function generateRefreshTokenPair(): { plaintext: string; hash: string } {
  const plaintext = randomBytes(48).toString('hex');
  const hash = sha256(plaintext);
  return { plaintext, hash };
}

/**
 * Computes a hex-encoded SHA-256 digest for API keys and refresh tokens.
 */
export function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}
