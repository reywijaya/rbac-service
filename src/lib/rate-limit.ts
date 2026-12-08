const MAX_FAILED_ATTEMPTS = 5;
const WINDOW_MS = 15 * 60 * 1000; // 15 minutes

interface AttemptRecord {
  count: number;
  windowStart: number;
}

const failedAttemptsStore = new Map<string, AttemptRecord>();

function normalizeKey(ip: string, identifier: string): string {
  return `${ip.toLowerCase()}::${identifier.trim().toLowerCase()}`;
}

export function checkLoginRateLimit(ip: string, identifier: string): { allowed: boolean; retryAfterSeconds: number } {
  const now = Date.now();
  const keys = [normalizeKey(ip, identifier), `ip::${ip.toLowerCase()}`];

  for (const key of keys) {
    const entry = failedAttemptsStore.get(key);
    if (!entry) continue;

    if (now - entry.windowStart >= WINDOW_MS) {
      failedAttemptsStore.delete(key);
      continue;
    }

    if (entry.count >= MAX_FAILED_ATTEMPTS) {
      const remainingMs = WINDOW_MS - (now - entry.windowStart);
      return {
        allowed: false,
        retryAfterSeconds: Math.max(1, Math.ceil(remainingMs / 1000)),
      };
    }
  }

  return { allowed: true, retryAfterSeconds: 0 };
}

export function recordFailedLoginAttempt(ip: string, identifier: string): void {
  const now = Date.now();
  const keys = [normalizeKey(ip, identifier), `ip::${ip.toLowerCase()}`];

  for (const key of keys) {
    const existing = failedAttemptsStore.get(key);
    if (!existing || now - existing.windowStart >= WINDOW_MS) {
      failedAttemptsStore.set(key, { count: 1, windowStart: now });
    } else {
      existing.count += 1;
      failedAttemptsStore.set(key, existing);
    }
  }
}

export function clearFailedLoginAttempts(ip: string, identifier: string): void {
  failedAttemptsStore.delete(normalizeKey(ip, identifier));
  failedAttemptsStore.delete(`ip::${ip.toLowerCase()}`);
}

export function resetRateLimitStore(): void {
  failedAttemptsStore.clear();
}
