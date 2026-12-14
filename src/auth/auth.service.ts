import {
  BadRequestException,
  ConflictException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Role } from '../generated/prisma/enums.js';
import type { User } from '../generated/prisma/client.js';
import { PrismaService } from '../prisma/prisma.service.js';
import {
  ACCESS_TOKEN_TTL_SECONDS,
  DEFAULT_JWT_SECRET,
  REFRESH_TOKEN_TTL_DAYS,
} from './auth.constants.js';
import type {
  AuthTokensResponse,
  CreateUserDto,
  LoginDto,
  RegisterDto,
  SanitizedUser,
} from './auth.types.js';
import {
  generateRefreshToken,
  hashPassword,
  hashToken,
  signJwt,
  verifyPassword,
} from './crypto.util.js';

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const MIN_PASSWORD_LENGTH = 8;

@Injectable()
export class AuthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
  ) {}

  async registerCustomer(dto: RegisterDto): Promise<AuthTokensResponse> {
    const email = this.normalizeAndValidateEmail(dto?.email);
    this.validatePassword(dto?.password);
    const name = this.normalizeName(dto?.name);

    const existing = await this.prisma.user.findUnique({ where: { email } });
    if (existing) {
      throw new ConflictException('An account with this email already exists');
    }

    const passwordHash = await hashPassword(dto.password);
    const user = await this.prisma.user.create({
      data: {
        email,
        name,
        passwordHash,
        role: Role.CUSTOMER,
        isActive: true,
      },
    });

    return this.issueTokens(user);
  }

  async login(dto: LoginDto): Promise<AuthTokensResponse> {
    const email = this.normalizeAndValidateEmail(dto?.email);
    if (typeof dto?.password !== 'string' || dto.password.length === 0) {
      throw new BadRequestException('Password is required');
    }

    const user = await this.prisma.user.findUnique({ where: { email } });
    if (!user) {
      throw new UnauthorizedException('Invalid email or password');
    }

    const passwordValid = await verifyPassword(dto.password, user.passwordHash);
    if (!passwordValid) {
      throw new UnauthorizedException('Invalid email or password');
    }

    if (!user.isActive) {
      throw new UnauthorizedException('Account is deactivated');
    }

    return this.issueTokens(user);
  }

  async refresh(refreshToken: string): Promise<AuthTokensResponse> {
    if (typeof refreshToken !== 'string' || refreshToken.trim().length === 0) {
      throw new BadRequestException('Refresh token is required');
    }

    const tokenHash = hashToken(refreshToken);
    const storedToken = await this.prisma.refreshToken.findUnique({
      where: { tokenHash },
      include: { user: true },
    });

    if (!storedToken || storedToken.revokedAt !== null) {
      throw new UnauthorizedException('Invalid or revoked refresh token');
    }

    if (storedToken.expiresAt <= new Date()) {
      throw new UnauthorizedException('Refresh token expired');
    }

    if (!storedToken.user.isActive) {
      throw new UnauthorizedException('Account is deactivated');
    }

    await this.prisma.refreshToken.update({
      where: { id: storedToken.id },
      data: { revokedAt: new Date() },
    });

    return this.issueTokens(storedToken.user);
  }

  async logout(refreshToken?: string): Promise<{ message: string }> {
    if (typeof refreshToken === 'string' && refreshToken.trim().length > 0) {
      const tokenHash = hashToken(refreshToken);
      await this.prisma.refreshToken.updateMany({
        where: { tokenHash, revokedAt: null },
        data: { revokedAt: new Date() },
      });
    }
    return { message: 'Logged out successfully' };
  }

  async getProfile(userId: number): Promise<SanitizedUser> {
    const user = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!user || !user.isActive) {
      throw new UnauthorizedException('User not found or inactive');
    }
    return this.sanitizeUser(user);
  }

  async createUserByAdmin(dto: CreateUserDto): Promise<SanitizedUser> {
    const email = this.normalizeAndValidateEmail(dto?.email);
    this.validatePassword(dto?.password);
    const name = this.normalizeName(dto?.name);
    const role = dto?.role ?? Role.STAFF;

    if (!Object.values(Role).includes(role)) {
      throw new BadRequestException('Invalid role');
    }

    const existing = await this.prisma.user.findUnique({ where: { email } });
    if (existing) {
      throw new ConflictException('An account with this email already exists');
    }

    const passwordHash = await hashPassword(dto.password);
    const user = await this.prisma.user.create({
      data: {
        email,
        name,
        passwordHash,
        role,
        isActive: true,
      },
    });

    return this.sanitizeUser(user);
  }

  async listUsers(roleFilter?: Role): Promise<SanitizedUser[]> {
    const users = await this.prisma.user.findMany({
      where: roleFilter ? { role: roleFilter } : undefined,
      orderBy: { createdAt: 'desc' },
    });

    return users.map((user) => this.sanitizeUser(user));
  }

  async updateUserStatus(userId: number, isActive: boolean): Promise<SanitizedUser> {
    if (typeof isActive !== 'boolean') {
      throw new BadRequestException('isActive must be a boolean');
    }

    const existing = await this.prisma.user.findUnique({ where: { id: userId } });
    if (!existing) {
      throw new NotFoundException('User not found');
    }

    const updated = await this.prisma.user.update({
      where: { id: userId },
      data: { isActive },
    });

    if (!isActive) {
      await this.prisma.refreshToken.updateMany({
        where: { userId, revokedAt: null },
        data: { revokedAt: new Date() },
      });
    }

    return this.sanitizeUser(updated);
  }

  private async issueTokens(user: User): Promise<AuthTokensResponse> {
    const secret = this.configService.get<string>('JWT_SECRET') || DEFAULT_JWT_SECRET;
    const accessToken = signJwt(
      {
        sub: user.id,
        email: user.email,
        role: user.role,
        name: user.name,
      },
      secret,
      ACCESS_TOKEN_TTL_SECONDS,
    );

    const refreshToken = generateRefreshToken();
    const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000);

    await this.prisma.refreshToken.create({
      data: {
        tokenHash: hashToken(refreshToken),
        userId: user.id,
        expiresAt,
      },
    });

    return {
      user: this.sanitizeUser(user),
      accessToken,
      refreshToken,
    };
  }

  private sanitizeUser(user: User): SanitizedUser {
    return {
      id: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      isActive: user.isActive,
      createdAt: user.createdAt,
      updatedAt: user.updatedAt,
    };
  }

  private normalizeAndValidateEmail(rawEmail: unknown): string {
    if (typeof rawEmail !== 'string') {
      throw new BadRequestException('Email is required');
    }
    const email = rawEmail.trim().toLowerCase();
    if (!EMAIL_REGEX.test(email)) {
      throw new BadRequestException('Invalid email format');
    }
    return email;
  }

  private validatePassword(password: unknown): void {
    if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
      throw new BadRequestException(
        `Password must be at least ${MIN_PASSWORD_LENGTH} characters long`,
      );
    }
  }

  private normalizeName(rawName: unknown): string | null {
    if (typeof rawName !== 'string') {
      return null;
    }
    const trimmed = rawName.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
}
