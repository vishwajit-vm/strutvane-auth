/**
 * Tables and resource types the role map is never pointed at through the framework's resource
 * catalog (catalog.ts): identity, authorization, tenancy, audit and framework bookkeeping.
 *
 * Why auth keeps its own list: the framework never describes these (its `isInternalTable` list,
 * `schema/internal-tables.ts`, plus the `{ internal: true }` flag), but the catalog is a container
 * binding any provider can replace. The same rule on auth's side means a rebound catalog can't
 * make a tenant wildcard or an `own` grant reach sessions, tokens, memberships or users.
 *
 * Kept in step with the framework's list (0.5.6) and extended with every table auth's own
 * migrations create and the tables of the deprecated Better Auth adapter. Checked twice: by table
 * name, and by the resource type such a table would have (`camelCase(singular(table))`), so a
 * description can't slip through by naming an internal resource with an innocent table.
 *
 * @module
 */

/** The framework's internal tables (0.5.6, `INTERNAL_TABLES`). */
const FRAMEWORK_TABLES = [
  'migrations',
  'seeders',
  'users',
  'sessions',
  'cache',
  'cache_locks',
  'jobs',
  'job_batches',
  'job_batch_jobs',
  'failed_jobs',
  'queue_locks',
  'queue_outbox',
  'queue_completed',
  'notifications',
  'schedule_locks',
  'password_reset_tokens',
  'personal_access_tokens',
  'passkeys',
  'roles',
  'permissions',
  'user_roles',
  'role_permissions',
  'team_members',
  'team_invitations',
  'teams',
  'audit_events',
  'strutvane_migrations',
] as const

/** Tables auth's own migrations create (`migrations/*.ts`) that the framework list doesn't name. */
const AUTH_TABLES = [
  'auth_counters',
  'auth_locks',
  'auth_one_time_tokens',
  'auth_sessions',
  'two_factor_recovery_codes',
  'strutvane_rate_limits',
] as const

/**
 * The deprecated Better Auth adapter's tables (`migrations-better-auth/`). Refused by table name
 * only: their singular names never collide with an app's plural tables, but their resource types
 * (`account`, `member`, `organization`, `invitation`, `verification`) are common business
 * resources (`accounts`, `members`), which must stay usable.
 */
const LEGACY_TABLES = [
  'user',
  'session',
  'account',
  'verification',
  'member',
  'organization',
  'invitation',
] as const

/** Every table refused by exact name. */
export const INTERNAL_TABLES: ReadonlySet<string> = new Set<string>([
  ...FRAMEWORK_TABLES,
  ...AUTH_TABLES,
  ...LEGACY_TABLES,
])

/** Table prefixes refused whatever follows: team memberships (as the framework), auth, framework. */
const INTERNAL_TABLE_PREFIXES = ['team_', 'auth_', 'strutvane_'] as const

/**
 * The resource types of the framework and auth tables above (`camelCase(singular(table))`), plus
 * names an app or the README uses for the same records (`apiToken`, `membership`).
 */
export const INTERNAL_TYPES: ReadonlySet<string> = new Set([
  'migration',
  'seeder',
  'user',
  'session',
  'cache',
  'cacheLock',
  'job',
  'jobBatch',
  'jobBatchJob',
  'failedJob',
  'queueLock',
  'queueOutbox',
  'queueCompleted',
  'notification',
  'scheduleLock',
  'passwordResetToken',
  'personalAccessToken',
  'apiToken',
  'passkey',
  'role',
  'permission',
  'userRole',
  'rolePermission',
  'team',
  'membership',
  'auditEvent',
  'twoFactorRecoveryCode',
])

/** Type prefixes refused whatever follows (`teamMember`, `authSession`, `strutvaneRateLimit`). */
const INTERNAL_TYPE_PREFIX = /^(?:team|auth|strutvane)[A-Z]/

/**
 * Whether the role map must never take a catalog description of `table`.
 *
 * @example
 * isInternalTable('team_members') // true
 * isInternalTable('projects') // false
 */
export function isInternalTable(table: string): boolean {
  return INTERNAL_TABLES.has(table) || INTERNAL_TABLE_PREFIXES.some((p) => table.startsWith(p))
}

/**
 * Whether the role map must never take a catalog description for resource `type`.
 *
 * @example
 * isInternalType('teamInvitation') // true
 * isInternalType('project') // false
 */
export function isInternalType(type: string): boolean {
  return INTERNAL_TYPES.has(type) || INTERNAL_TYPE_PREFIX.test(type)
}
