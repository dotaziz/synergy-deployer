import { ApiError } from './api'
import { db, query } from './db'
import { decryptSecret, tagSecret, vaultTag } from './secret-crypto'
import { getVault, type VaultClient } from './vault'
import type { SecretType } from '@synergyafriq/vault'

// Copies Manager-held credentials into Synergy Vault so staff find them there instead of sharing them.
// Each copied value is rewritten as "vault:<path>@<version>#<ciphertext>", which decryptSecret still
// reads, so nothing else in the Manager changes. The Manager stays in charge of these credentials:
// it applies password changes to the real database, and the next sync stores the new value as a
// new vault version. Pending (in-flight) passwords are never copied.
//
// Deliberately left out: short-lived job payloads and plans (they expire with the job), archived
// records of removed apps, and webhook secrets, whose stored ciphertext is hashed to check incoming
// pushes (managed-servers.ts), so tagging it would break webhooks.

export interface SyncSource {
  /** Shown in reports. */
  label: string
  table: string
  column: string
  /** Selects the rows to copy with the fields buildPath and labels need. "$col" is the column. */
  select: string
  path: (row: Record<string, any>) => string
  labels: (row: Record<string, any>) => Record<string, string>
  /** Primary key column, default "id". */
  key?: string
  /** Vault secret type, default "password". */
  type?: SecretType
  /** How to decrypt the stored value, default decryptSecret. */
  decrypt?: (stored: string) => string | Promise<string>
  /** Turns the decrypted value into what is stored in the vault, e.g. JSON to .env text. */
  encode?: (value: string) => string
}

/** "Acme SQL 01" -> "acme-sql-01"; ids keep paths unique when names repeat or change. */
export function segment(name: unknown, id: unknown) {
  const slug = String(name ?? '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40)
  const short = String(id ?? '').replace(/-/g, '').slice(0, 8)
  return [slug, short].filter(Boolean).join('-') || 'unnamed'
}

const label = (value: unknown) => String(value ?? '').slice(0, 200)

const notTagged = (column: string) => `${column} is not null and ${column} not like 'vault:%'`
/** Sources that belong to no server run only in a full sync, not a per-server one. */
const allServers = `$1::uuid is null`

const VAULT_KEY_NAMES = ['VAULT_MASTER_KEY', 'VAULT_MASTER_KEY_FILE', 'VAULT_PREVIOUS_MASTER_KEYS']

/** {"A":"1","B":"two words"} -> "A=1\nB=\"two words\"\n", so app environments read naturally in the vault. */
export function envText(json: string) {
  const values = JSON.parse(json) as Record<string, unknown>
  // A Synergy Vault deployed by this Manager: its master key must never be stored inside the vault it
  // protects (anyone who can read the folder could then decrypt a stolen database backup). Not copied.
  if (VAULT_KEY_NAMES.some(name => name in values)) return ''
  return Object.keys(values).sort().map(name => {
    const value = String(values[name] ?? '')
    return `${name}=${/^[A-Za-z0-9_./:@+=-]*$/.test(value) ? value : `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n')}"`}`
  }).join('\n') + (Object.keys(values).length ? '\n' : '')
}

/** Stored connection JSON -> just its password; the rest is non-secret and already in labels. */
export function jsonPassword(json: string) {
  const password = (JSON.parse(json) as { password?: unknown }).password
  return typeof password === 'string' ? password : ''
}

export const SOURCES: SyncSource[] = [
  // Managed servers ---------------------------------------------------------------------------------
  {
    label: 'Database passwords on servers',
    table: 'remote_storage_services',
    column: 'password_ciphertext',
    select: `select s.id, s.server_id, s.name, s.database_name, s.username, s.password_ciphertext as stored, m.name as server_name, c.provider
      from remote_storage_services s join managed_servers m on m.id = s.server_id
      join remote_storage_connections c on c.id = s.connection_id and c.server_id = s.server_id
      where ${notTagged('s.password_ciphertext')} and ($1::uuid is null or s.server_id = $1)`,
    path: row => `servers/${segment(row.server_name, row.server_id)}/databases/${segment(row.database_name || row.name, row.id)}/password`,
    labels: row => ({ server: label(row.server_name), database: label(row.database_name), username: label(row.username), provider: label(row.provider), managed_by: 'manager' }),
  },
  {
    label: 'Database server administrator logins',
    table: 'remote_storage_connections',
    column: 'password_ciphertext',
    select: `select c.id, c.server_id, c.name, c.provider, c.host, c.username, c.password_ciphertext as stored, m.name as server_name
      from remote_storage_connections c join managed_servers m on m.id = c.server_id
      where ${notTagged('c.password_ciphertext')} and ($1::uuid is null or c.server_id = $1)`,
    path: row => `servers/${segment(row.server_name, row.server_id)}/connections/${segment(row.name, row.id)}/admin`,
    labels: row => ({ server: label(row.server_name), host: label(row.host), username: label(row.username), provider: label(row.provider), managed_by: 'manager' }),
  },
  {
    // Databases created by an app's guided setup. Apps moved to the Storage catalog are covered above.
    label: 'App databases from guided setup',
    table: 'remote_apps',
    column: 'database_ciphertext',
    encode: jsonPassword,
    select: `select a.id, a.server_id, a.name, a.database_config->>'database' as database_name, a.database_config->>'username' as username,
        a.database_config->>'provider' as provider, a.database_ciphertext as stored, m.name as server_name
      from remote_apps a join managed_servers m on m.id = a.server_id
      where ${notTagged('a.database_ciphertext')} and a.database_config->>'status' = 'ready' and not coalesce(a.storage_catalog_enabled, false)
        and ($1::uuid is null or a.server_id = $1)`,
    path: row => `servers/${segment(row.server_name, row.server_id)}/databases/${segment(row.database_name, row.id)}/password`,
    labels: row => ({ server: label(row.server_name), app: label(row.name), database: label(row.database_name), username: label(row.username), provider: label(row.provider), managed_by: 'manager' }),
  },
  {
    // The administrator login a database install creates; app databases are provisioned with it.
    label: 'Database engines installed on servers',
    table: 'remote_service_operations',
    column: 'credentials_ciphertext',
    encode: jsonPassword,
    select: `select o.id, o.server_id, o.service_id, o.credentials_ciphertext as stored, m.name as server_name
      from remote_service_operations o join managed_servers m on m.id = o.server_id
      where ${notTagged('o.credentials_ciphertext')} and o.status = 'success' and o.service_id in ('postgresql', 'mysql', 'mariadb')
        and ($1::uuid is null or o.server_id = $1)`,
    path: row => `servers/${segment(row.server_name, row.server_id)}/engines/${segment(row.service_id, row.id)}/admin`,
    labels: row => ({ server: label(row.server_name), provider: label(row.service_id), managed_by: 'manager' }),
  },
  {
    label: 'Application environments on servers',
    table: 'remote_apps',
    column: 'env_ciphertext',
    type: 'env_bundle',
    encode: envText,
    select: `select a.id, a.server_id, a.name, a.environment_name, a.env_ciphertext as stored, m.name as server_name
      from remote_apps a join managed_servers m on m.id = a.server_id
      where ${notTagged('a.env_ciphertext')} and ($1::uuid is null or a.server_id = $1)`,
    path: row => `servers/${segment(row.server_name, row.server_id)}/apps/${segment(row.name, row.id)}/env`,
    labels: row => ({ server: label(row.server_name), app: label(row.name), environment: label(row.environment_name), managed_by: 'manager' }),
  },
  {
    label: 'AI keys for servers',
    table: 'remote_ai_settings',
    column: 'key_ciphertext',
    key: 'server_id',
    type: 'api_key',
    select: `select r.server_id as id, r.server_id, r.key_ciphertext as stored, m.name as server_name
      from remote_ai_settings r join managed_servers m on m.id = r.server_id
      where ${notTagged('r.key_ciphertext')} and ($1::uuid is null or r.server_id = $1)`,
    path: row => `servers/${segment(row.server_name, row.server_id)}/ai/api-key`,
    labels: row => ({ server: label(row.server_name), managed_by: 'manager' }),
  },
  // The Manager's own databases and projects ----------------------------------------------------------
  {
    label: 'Project databases',
    table: 'project_databases',
    column: 'password_ciphertext',
    key: 'project_id',
    select: `select d.project_id as id, d.database_name, d.role_name, d.password_ciphertext as stored, p.name as project_name, p.slug
      from project_databases d join projects p on p.id = d.project_id
      where ${notTagged('d.password_ciphertext')} and ${allServers}`,
    path: row => `deployer/${segment(row.slug || row.project_name, row.id)}/database/password`,
    labels: row => ({ project: label(row.project_name), database: label(row.database_name), username: label(row.role_name), managed_by: 'manager' }),
  },
  {
    label: 'Project data services',
    table: 'project_data_services',
    column: 'password_ciphertext',
    select: `select s.id, s.name, s.database_name, s.username, s.password_ciphertext as stored, p.name as project_name, p.slug, c.provider
      from project_data_services s join projects p on p.id = s.project_id join data_connections c on c.id = s.connection_id
      where ${notTagged('s.password_ciphertext')} and ${allServers}`,
    path: row => `deployer/${segment(row.slug || row.project_name, null)}/databases/${segment(row.name, row.id)}/password`,
    labels: row => ({ project: label(row.project_name), database: label(row.database_name), username: label(row.username), provider: label(row.provider), managed_by: 'manager' }),
  },
  {
    label: 'Database server connections',
    table: 'data_connections',
    column: 'password_ciphertext',
    select: `select c.id, c.name, c.provider, c.host, c.username, c.password_ciphertext as stored
      from data_connections c where ${notTagged('c.password_ciphertext')} and ${allServers}`,
    path: row => `manager/database-servers/${segment(row.name, row.id)}/admin`,
    labels: row => ({ connection: label(row.name), host: label(row.host), username: label(row.username), provider: label(row.provider), managed_by: 'manager' }),
  },
  // Integrations ---------------------------------------------------------------------------------------
  {
    label: 'Cloudflare tokens',
    table: 'cloudflare_connections',
    column: 'token_ciphertext',
    type: 'api_key',
    select: `select c.id, c.name, c.token_ciphertext as stored from cloudflare_connections c where ${notTagged('c.token_ciphertext')} and ${allServers}`,
    path: row => `integrations/cloudflare/${segment(row.name, row.id)}/token`,
    labels: row => ({ connection: label(row.name), managed_by: 'manager' }),
  },
  {
    label: 'Git provider tokens',
    table: 'github_connections',
    column: 'token_ciphertext',
    type: 'access_token',
    // Git tokens have their own key; load that code only when a token is copied.
    decrypt: async stored => (await import('./github-connections')).decryptToken(stored),
    select: `select c.id, c.name, c.account_login, c.token_ciphertext as stored from github_connections c where ${notTagged('c.token_ciphertext')} and ${allServers}`,
    path: row => `integrations/git/${segment(row.name, row.id)}/token`,
    labels: row => ({ connection: label(row.name), account: label(row.account_login), managed_by: 'manager' }),
  },
  {
    label: 'Manager AI key',
    table: 'manager_ai_settings',
    column: 'key_ciphertext',
    type: 'api_key',
    select: `select s.id, s.key_ciphertext as stored from manager_ai_settings s where ${notTagged('s.key_ciphertext')} and ${allServers}`,
    path: () => 'integrations/ai/manager/api-key',
    labels: () => ({ managed_by: 'manager' }),
  },
]

export interface SyncReport { source: string; copied: number; skipped: number; failed: Array<{ id: string; error: string }>; planned: string[] }

/**
 * Copies every untagged credential into the vault. With dryRun, only reports what would be copied.
 * Safe to run repeatedly and concurrently; see publishOne.
 */
export async function syncSecretsToVault(options: { dryRun?: boolean; serverId?: string; vault?: VaultClient | null; sources?: SyncSource[] } = {}): Promise<SyncReport[]> {
  const vault = options.vault === undefined ? getVault() : options.vault
  if (!vault) return []
  const reports: SyncReport[] = []
  for (const source of options.sources ?? SOURCES) {
    const report: SyncReport = { source: source.label, copied: 0, skipped: 0, failed: [], planned: [] }
    let rows: Record<string, any>[]
    try {
      rows = (await query(source.select, [options.serverId ?? null])).rows
    } catch (error) {
      // Each feature creates its tables when first used; a missing table means nothing to copy.
      if ((error as { code?: string }).code === '42P01') { reports.push(report); continue }
      throw error
    }
    for (const row of rows) {
      const path = source.path(row)
      if (options.dryRun) {
        // Preview what a real run would copy, including values it deliberately skips (e.g. a vault's master key).
        try {
          const plain = await (source.decrypt ?? decryptSecret)(row.stored)
          if (source.encode ? source.encode(plain) : plain) report.planned.push(path); else report.skipped++
        } catch (error) {
          report.failed.push({ id: String(row.id), error: error instanceof Error ? error.message.slice(0, 300) : 'failed' })
        }
        continue
      }
      try {
        report[await publishOne(vault, source, row, path)]++
      } catch (error) {
        report.failed.push({ id: String(row.id), error: error instanceof Error ? error.message.slice(0, 300) : 'failed' })
      }
    }
    reports.push(report)
  }
  return reports
}

/**
 * Copies one credential. Publication is serialized per credential with a transaction-scoped advisory
 * lock, and the value is re-read under that lock: two overlapping sync runs can therefore never publish
 * an older value after a newer one has been published and tagged. A Manager write that lands while the
 * lock is held makes the final update miss; the newer value is then published by the next run as a
 * later version, so the vault's latest version always ends up matching the Manager.
 */
// The vault version the sync last wrote (or found) at each path, so a value someone added in the vault
// afterwards is noticed instead of silently replaced.
let syncStateSchema: Promise<unknown> | undefined
function ensureSyncState() {
  return syncStateSchema ??= query(`create table if not exists vault_sync_versions (
    path text primary key, version integer not null, updated_at timestamptz not null default now())`).catch(error => { syncStateSchema = undefined; throw error })
}

async function latestInVault(vault: VaultClient, path: string, label: string) {
  try { return await vault.get(path, `Checked before copying from the Manager (${label})`) } catch (error) {
    if (error instanceof ApiError && error.status === 404) return null
    throw error
  }
}

async function publishOne(vault: VaultClient, source: SyncSource, row: Record<string, any>, path: string): Promise<'copied' | 'skipped'> {
  await ensureSyncState()
  const client = await db.connect()
  try {
    await client.query('begin')
    const key = source.key ?? 'id'
    await client.query('select pg_advisory_xact_lock(hashtext($1))', [`vault-sync:${source.table}:${row.id}`])
    const current = (await client.query(`select ${source.column} as stored from ${source.table} where ${key} = $1`, [row.id])).rows[0]?.stored as string | null | undefined
    const tag = vaultTag(current)
    if (tag) {
      // Remember what earlier syncs (and versions of the Manager before this table existed) published.
      await client.query('insert into vault_sync_versions (path, version) values ($1, $2) on conflict (path) do nothing', [tag.path, tag.version])
    }
    if (!current || tag) { await client.query('commit'); return 'skipped' }
    const plain = await (source.decrypt ?? decryptSecret)(current)
    const value = source.encode ? source.encode(plain) : plain
    if (!value) { await client.query('commit'); return 'skipped' }
    const known = (await client.query('select version from vault_sync_versions where path = $1', [path])).rows[0]?.version as number | undefined
    const existing = await latestInVault(vault, path, source.label)
    let version: number
    if (existing && existing.value === value) {
      // Already there (for example from a run interrupted after the copy): tag it, no duplicate version.
      version = existing.version
    } else if (existing && existing.version > (known ?? 0)) {
      throw new Error(`The vault has a newer value at ${path} (version ${existing.version}) that the Manager did not write, so the Manager's value was not copied over it. The Manager's value is the one in use: change the credential in the Manager, or disable the newer vault version, then the next sync copies it.`)
    } else {
      // Conditional on the version just read: a person who adds one in between keeps theirs as the latest.
      try {
        ({ version } = await vault.put(path, value, `Copied from the Manager (${source.label})`, { type: source.type ?? 'password', labels: source.labels(row), expectedLatest: existing?.version ?? 0 }))
      } catch (error) {
        if (error instanceof ApiError && error.status === 409) throw new Error(`The vault value at ${path} changed while the Manager was copying it, so the Manager's value was not copied over it. The next sync checks it again.`)
        throw error
      }
    }
    // Only replace the exact value we published; a concurrent Manager write is picked up next time.
    const updated = await client.query(`update ${source.table} set ${source.column} = $1 where ${key} = $2 and ${source.column} = $3`, [tagSecret(path, version, current), row.id, current])
    await client.query('insert into vault_sync_versions (path, version) values ($1, $2) on conflict (path) do update set version = excluded.version, updated_at = now()', [path, version])
    await client.query('commit')
    return updated.rowCount ? 'copied' : 'skipped'
  } catch (error) {
    await client.query('rollback').catch(() => undefined)
    throw error
  } finally {
    client.release()
  }
}

/** Background tick: copy new and changed credentials. Quiet unless something fails. */
export async function vaultSyncTick() {
  const reports = await syncSecretsToVault()
  for (const report of reports) {
    if (report.failed.length) console.error(`[Vault] Could not copy ${report.failed.length} of ${report.source.toLowerCase()} to the vault:`, report.failed[0].error)
  }
}
