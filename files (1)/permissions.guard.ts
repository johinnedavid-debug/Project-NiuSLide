import {
  CanActivate,
  ExecutionContext,
  ForbiddenException,
  Injectable,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { PrismaService } from '../prisma/prisma.service';
import { PERMISSION_KEY, RequiredPermission } from '../decorators/require-permission.decorator';

/**
 * Resolves the target organization for the request (header takes priority,
 * falls back to a route param) and checks whether the authenticated user's
 * membership in that org grants the declared permission.
 *
 * This is intentionally NOT "does the user have this permission anywhere" —
 * a teacher's permissions at School A must not leak into School B. Every
 * check is (user, organization)-scoped, matching the OrganizationMembership
 * model in the schema.
 */
@Injectable()
export class PermissionsGuard implements CanActivate {
  constructor(
    private readonly reflector: Reflector,
    private readonly prisma: PrismaService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const required = this.reflector.getAllAndOverride<RequiredPermission>(PERMISSION_KEY, [
      context.getHandler(),
      context.getClass(),
    ]);

    // No @RequirePermission declared -> route only needs authentication,
    // which JwtAuthGuard already enforced.
    if (!required) return true;

    const request = context.switchToHttp().getRequest();
    const user = request.user;
    if (!user) throw new ForbiddenException('Not authenticated');

    const organizationId =
      request.headers['x-organization-id'] || request.params?.organizationId;

    if (!organizationId) {
      throw new ForbiddenException(
        'This action requires an organization context (X-Organization-Id header)',
      );
    }

    const membership = await this.prisma.organizationMembership.findUnique({
      where: { userId_organizationId: { userId: user.id, organizationId } },
      include: { role: { include: { permissions: { include: { permission: true } } } } },
    });

    if (!membership || membership.status !== 'ACTIVE') {
      throw new ForbiddenException('No active membership in this organization');
    }

    const hasPermission = membership.role.permissions.some(
      (rp: { permission: { resource: string; action: string } }) =>
        rp.permission.resource === required.resource && rp.permission.action === required.action,
    );

    if (!hasPermission) {
      throw new ForbiddenException(
        `Missing permission: ${required.resource}:${required.action}`,
      );
    }

    // Downstream handlers can read the resolved org + role without re-querying.
    request.organizationId = organizationId;
    request.membership = membership;

    return true;
  }
}
