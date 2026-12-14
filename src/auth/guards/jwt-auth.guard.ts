import {
  CanActivate,
  ExecutionContext,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type { Request } from 'express';
import { Role } from '../../generated/prisma/enums.js';
import { DEFAULT_JWT_SECRET } from '../auth.constants.js';
import type { AuthenticatedUser } from '../auth.types.js';
import { verifyJwt } from '../crypto.util.js';

type RequestWithUser = Request & { user?: AuthenticatedUser };

@Injectable()
export class JwtAuthGuard implements CanActivate {
  constructor(private readonly configService: ConfigService) {}

  canActivate(context: ExecutionContext): boolean {
    const request = context.switchToHttp().getRequest<RequestWithUser>();
    const token = this.extractToken(request);

    if (!token) {
      throw new UnauthorizedException('Missing authentication token');
    }

    const secret = this.configService.get<string>('JWT_SECRET') || DEFAULT_JWT_SECRET;

    try {
      const claims = verifyJwt(token, secret);
      request.user = {
        sub: claims.sub,
        email: claims.email,
        role: claims.role as Role,
        name: claims.name,
      };
      return true;
    } catch {
      throw new UnauthorizedException('Invalid or expired authentication token');
    }
  }

  private extractToken(request: Request): string | null {
    const authHeader = request.headers.authorization;
    if (authHeader) {
      const [scheme, token] = authHeader.split(' ');
      if (scheme?.toLowerCase() === 'bearer' && token) {
        return token;
      }
    }

    const cookieHeader = request.headers.cookie;
    if (cookieHeader) {
      for (const part of cookieHeader.split(';')) {
        const [key, ...valueParts] = part.trim().split('=');
        if (key === 'accessToken' && valueParts.length > 0) {
          return decodeURIComponent(valueParts.join('='));
        }
      }
    }

    return null;
  }
}
