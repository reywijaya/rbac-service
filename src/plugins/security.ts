import { Elysia } from 'elysia';

export const securityHeadersPlugin = new Elysia({ name: 'security-headers' }).onAfterHandle(
  { as: 'global' },
  ({ set, path }) => {
    set.headers['x-content-type-options'] = 'nosniff';
    set.headers['x-frame-options'] = 'DENY';
    set.headers['x-xss-protection'] = '0';
    set.headers['referrer-policy'] = 'strict-origin-when-cross-origin';
    set.headers['x-dns-prefetch-control'] = 'off';
    set.headers['x-permitted-cross-domain-policies'] = 'none';
    set.headers['permissions-policy'] = 'camera=(), microphone=(), geolocation=()';

    if (process.env.NODE_ENV === 'production') {
      set.headers['strict-transport-security'] = 'max-age=31536000; includeSubDomains';
    }

    if (!path.startsWith('/docs')) {
      set.headers['content-security-policy'] = "default-src 'none'; frame-ancestors 'none'";
    }
  }
);
