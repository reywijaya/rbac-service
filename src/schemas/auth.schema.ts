import { t } from 'elysia';

export const LoginBodySchema = t.Object({
  identifier: t.Optional(t.String({ minLength: 1, description: 'Username or email address' })),
  email: t.Optional(t.String({ minLength: 1 })),
  username: t.Optional(t.String({ minLength: 1 })),
  password: t.String({ minLength: 1 }),
});

export const RefreshTokenBodySchema = t.Object({
  refresh_token: t.String({ minLength: 16 }),
});

export const LogoutBodySchema = t.Optional(
  t.Object({
    refresh_token: t.Optional(t.String({ minLength: 16 })),
  })
);
