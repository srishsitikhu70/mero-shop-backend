import { ExecutionContext, ForbiddenException, UnauthorizedException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Reflector } from '@nestjs/core';
import { describe, expect, it, vi } from 'vitest';
import { Role } from '../generated/prisma/enums.js';
import { signJwt } from './crypto.util.js';
import { JwtAuthGuard } from './guards/jwt-auth.guard.js';
import { RolesGuard } from './guards/roles.guard.js';

function createHttpContext(request: Record<string, unknown>): ExecutionContext {
  return {
    switchToHttp: () => ({
      getRequest: () => request,
    }),
    getHandler: () => ({}),
    getClass: () => ({}),
  } as unknown as ExecutionContext;
}

describe('JwtAuthGuard & RolesGuard', () => {
  const secret = 'guard-test-secret';
  const configService = {
    get: vi.fn().mockReturnValue(secret),
  } as unknown as ConfigService;

  it('allows valid Bearer token and attaches user to request', () => {
    const guard = new JwtAuthGuard(configService);
    const token = signJwt(
      { sub: 1, email: 'admin@example.com', role: Role.ADMIN, name: 'Admin' },
      secret,
      300,
    );
    const request: Record<string, unknown> = {
      headers: { authorization: `Bearer ${token}` },
    };

    const allowed = guard.canActivate(createHttpContext(request));
    expect(allowed).toBe(true);
    expect(request.user).toEqual({
      sub: 1,
      email: 'admin@example.com',
      role: Role.ADMIN,
      name: 'Admin',
    });
  });

  it('rejects missing or invalid Bearer token', () => {
    const guard = new JwtAuthGuard(configService);
    const request: Record<string, unknown> = { headers: {} };

    expect(() => guard.canActivate(createHttpContext(request))).toThrow(UnauthorizedException);
  });

  it('enforces @Roles metadata in RolesGuard', () => {
    const reflector = {
      getAllAndOverride: vi.fn().mockReturnValue([Role.ADMIN, Role.STAFF]),
    } as unknown as Reflector;
    const rolesGuard = new RolesGuard(reflector);

    expect(
      rolesGuard.canActivate(createHttpContext({ user: { role: Role.STAFF } })),
    ).toBe(true);

    expect(() =>
      rolesGuard.canActivate(createHttpContext({ user: { role: Role.CUSTOMER } })),
    ).toThrow(ForbiddenException);
  });
});
