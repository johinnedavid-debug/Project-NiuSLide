/**
 * Seeds baseline RBAC data: system roles + their permissions.
 * Run: npx prisma db seed
 *
 * Design note: permissions are (resource, action) pairs. Roles are just
 * named bundles of permissions, so adding a new role (e.g. "proctor")
 * later is a data change, not a code/migration change.
 */
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

const PERMISSIONS: Array<{ resource: string; action: string }> = [
  { resource: 'course', action: 'create' },
  { resource: 'course', action: 'read' },
  { resource: 'course', action: 'update' },
  { resource: 'course', action: 'delete' },
  { resource: 'course', action: 'publish' },
  { resource: 'assignment', action: 'create' },
  { resource: 'assignment', action: 'grade' },
  { resource: 'assessment', action: 'create' },
  { resource: 'assessment', action: 'grade' },
  { resource: 'attendance', action: 'record' },
  { resource: 'grade', action: 'read' },
  { resource: 'grade', action: 'update' },
  { resource: 'report', action: 'generate' },
  { resource: 'user', action: 'invite' },
  { resource: 'user', action: 'manage' },
  { resource: 'organization', action: 'manage' },
  { resource: 'billing', action: 'manage' },
];

const ROLE_PERMISSIONS: Record<string, string[]> = {
  student: ['course:read', 'grade:read'],
  teacher: [
    'course:create', 'course:read', 'course:update', 'course:publish',
    'assignment:create', 'assignment:grade',
    'assessment:create', 'assessment:grade',
    'attendance:record',
    'grade:read', 'grade:update',
  ],
  school_admin: [
    'course:create', 'course:read', 'course:update', 'course:delete', 'course:publish',
    'user:invite', 'user:manage',
    'report:generate',
    'grade:read',
  ],
  doe_admin: ['report:generate', 'course:read', 'grade:read', 'organization:manage'],
  parent: ['grade:read'],
  super_admin: PERMISSIONS.map((p) => `${p.resource}:${p.action}`),
};

async function main() {
  console.log('Seeding permissions...');
  for (const p of PERMISSIONS) {
    await prisma.permission.upsert({
      where: { resource_action: { resource: p.resource, action: p.action } },
      update: {},
      create: p,
    });
  }

  console.log('Seeding roles...');
  for (const [roleName, permKeys] of Object.entries(ROLE_PERMISSIONS)) {
    const role = await prisma.role.upsert({
      where: { name: roleName },
      update: {},
      create: { name: roleName, isSystem: true },
    });

    for (const key of permKeys) {
      const [resource, action] = key.split(':');
      const permission = await prisma.permission.findUniqueOrThrow({
        where: { resource_action: { resource, action } },
      });
      await prisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: role.id, permissionId: permission.id } },
        update: {},
        create: { roleId: role.id, permissionId: permission.id },
      });
    }
  }

  console.log('Seed complete.');
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(() => prisma.$disconnect());
