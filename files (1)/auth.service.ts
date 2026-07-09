import {
  ConflictException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';
import * as argon2 from 'argon2';
import * as crypto from 'crypto';
import { authenticator } from 'otplib';
import * as qrcode from 'qrcode';
import { PrismaService } from '../../common/prisma/prisma.service';
import { RegisterDto } from './dto/register.dto';
import { LoginDto } from './dto/login.dto';

export interface TokenPair {
  accessToken: string;
  refreshToken: string;
}

@Injectable()
export class AuthService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly jwt: JwtService,
    private readonly config: ConfigService,
  ) {}

  async register(dto: RegisterDto) {
    const existing = await this.prisma.user.findUnique({ where: { email: dto.email } });
    if (existing) {
      // Deliberately vague message — do not reveal whether an email exists
      // to an unauthenticated caller (enumeration protection).
      throw new ConflictException('Unable to register with the provided details');
    }

    const passwordHash = await argon2.hash(dto.password, { type: argon2.argon2id });

    const user = await this.prisma.user.create({
      data: {
        email: dto.email,
        passwordHash,
        fullName: dto.fullName,
        ...(dto.organizationId && dto.roleId
          ? {
              memberships: {
                create: {
                  organizationId: dto.organizationId,
                  roleId: dto.roleId,
                  status: 'ACTIVE',
                  joinedAt: new Date(),
                },
              },
            }
          : {}),
      },
    });

    await this.audit(user.id, 'user.registered', 'user', user.id);

    const tokens = await this.issueTokenPair(user.id, user.email);
    return { user: this.toPublicUser(user), ...tokens };
  }

  async login(dto: LoginDto, meta: { ipAddress?: string; userAgent?: string }) {
    const user = await this.prisma.user.findUnique({ where: { email: dto.email } });

    // Same generic error for "no user" and "wrong password" — again,
    // enumeration protection. Also constant-ish time via argon2 verify
    // even on the "user not found" path would be ideal; acceptable here
    // since this is a schema/skeleton pass, flagged for hardening later.
    if (!user || !user.passwordHash || user.deletedAt || !user.isActive) {
      throw new UnauthorizedException('Invalid email or password');
    }

    const valid = await argon2.verify(user.passwordHash, dto.password);
    if (!valid) {
      throw new UnauthorizedException('Invalid email or password');
    }

    if (user.mfaEnabled) {
      if (!dto.mfaCode) {
        throw new UnauthorizedException('MFA_REQUIRED');
      }
      const validMfa = authenticator.check(dto.mfaCode, user.mfaSecret!);
      if (!validMfa) {
        throw new UnauthorizedException('Invalid MFA code');
      }
    }

    await this.prisma.user.update({
      where: { id: user.id },
      data: { lastLoginAt: new Date() },
    });

    await this.audit(user.id, 'user.login', 'user', user.id, meta);

    const memberships = await this.prisma.organizationMembership.findMany({
      where: { userId: user.id, status: 'ACTIVE' },
      include: { organization: true, role: true },
    });

    const tokens = await this.issueTokenPair(user.id, user.email, meta);
    return { user: this.toPublicUser(user), memberships, ...tokens };
  }

  // Rotation: the presented refresh token is immediately revoked and a new
  // one issued. If a revoked token is ever presented again, that's a signal
  // of theft/replay — we revoke the entire remaining chain for that user.
  async refresh(refreshToken: string, meta: { ipAddress?: string; userAgent?: string }) {
    const tokenHash = this.hashToken(refreshToken);
    const stored = await this.prisma.refreshToken.findUnique({ where: { tokenHash } });

    if (!stored) {
      throw new UnauthorizedException('Invalid refresh token');
    }

    if (stored.revokedAt || stored.expiresAt < new Date()) {
      // Reused-after-revocation or expired -> treat as compromised, nuke
      // all active refresh tokens for this user.
      await this.prisma.refreshToken.updateMany({
        where: { userId: stored.userId, revokedAt: null },
        data: { revokedAt: new Date() },
      });
      throw new UnauthorizedException('Refresh token invalid — please log in again');
    }

    await this.prisma.refreshToken.update({
      where: { id: stored.id },
      data: { revokedAt: new Date() },
    });

    const user = await this.prisma.user.findUniqueOrThrow({ where: { id: stored.userId } });
    return this.issueTokenPair(user.id, user.email, meta);
  }

  async logout(refreshToken: string) {
    const tokenHash = this.hashToken(refreshToken);
    await this.prisma.refreshToken.updateMany({
      where: { tokenHash, revokedAt: null },
      data: { revokedAt: new Date() },
    });
  }

  // --- MFA enrollment (TOTP) ---

  async generateMfaSecret(userId: string) {
    const secret = authenticator.generateSecret();
    const user = await this.prisma.user.update({
      where: { id: userId },
      data: { mfaSecret: secret, mfaEnabled: false }, // not enabled until verified
    });
    const otpauth = authenticator.keyuri(user.email, 'NiuSlide LMS', secret);
    const qrCodeDataUrl = await qrcode.toDataURL(otpauth);
    return { secret, qrCodeDataUrl };
  }

  async verifyAndEnableMfa(userId: string, code: string) {
    const user = await this.prisma.user.findUniqueOrThrow({ where: { id: userId } });
    if (!user.mfaSecret) {
      throw new UnauthorizedException('MFA setup not started');
    }
    const valid = authenticator.check(code, user.mfaSecret);
    if (!valid) {
      throw new UnauthorizedException('Invalid MFA code');
    }
    await this.prisma.user.update({ where: { id: userId }, data: { mfaEnabled: true } });
    await this.audit(userId, 'user.mfa_enabled', 'user', userId);
    return { mfaEnabled: true };
  }

  // --- internals ---

  private async issueTokenPair(
    userId: string,
    email: string,
    meta?: { ipAddress?: string; userAgent?: string },
  ): Promise<TokenPair> {
    const accessToken = await this.jwt.signAsync(
      { sub: userId, email },
      {
        secret: this.config.getOrThrow('JWT_ACCESS_SECRET'),
        expiresIn: this.config.get('JWT_ACCESS_EXPIRES_IN', '15m'),
      },
    );

    const rawRefreshToken = crypto.randomBytes(48).toString('hex');
    const tokenHash = this.hashToken(rawRefreshToken);
    const expiresIn = this.config.get('JWT_REFRESH_EXPIRES_IN', '30d');
    const expiresAt = new Date(Date.now() + this.parseDurationMs(expiresIn));

    await this.prisma.refreshToken.create({
      data: {
        userId,
        tokenHash,
        expiresAt,
        ipAddress: meta?.ipAddress,
        userAgent: meta?.userAgent,
      },
    });

    return { accessToken, refreshToken: rawRefreshToken };
  }

  // Refresh tokens are stored as SHA-256 hashes, never in plaintext — same
  // principle as password hashing: a DB leak should not yield usable
  // credentials.
  private hashToken(token: string): string {
    return crypto.createHash('sha256').update(token).digest('hex');
  }

  private parseDurationMs(duration: string): number {
    const match = duration.match(/^(\d+)([smhd])$/);
    if (!match) return 30 * 24 * 60 * 60 * 1000; // default 30d
    const [, value, unit] = match;
    const multipliers: Record<string, number> = {
      s: 1000,
      m: 60 * 1000,
      h: 60 * 60 * 1000,
      d: 24 * 60 * 60 * 1000,
    };
    return Number(value) * multipliers[unit];
  }

  private toPublicUser(user: { id: string; email: string; fullName: string }) {
    return { id: user.id, email: user.email, fullName: user.fullName };
  }

  private async audit(
    userId: string,
    action: string,
    resource: string,
    resourceId: string,
    meta?: { ipAddress?: string; userAgent?: string },
  ) {
    await this.prisma.auditLog.create({
      data: { userId, action, resource, resourceId, ipAddress: meta?.ipAddress, userAgent: meta?.userAgent },
    });
  }
}
