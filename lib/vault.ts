import { ApiError } from './api'
import { randomBytes } from 'node:crypto'
import { VaultClient as SynergyVaultClient, VaultClientError, type ProvisionEntry, type ProvisionResult, type SecretType } from '@synergyafriq/vault'
import { generatePassword, vaultPath, vaultPurpose } from './vault-policy'

// The Manager talks to Synergy Vault only through this interface. All Manager secrets live in one
// vault project (VAULT_PROJECT) under the folders in VAULT_PREFIXES, e.g. servers/<server>/databases/<db>/password.

export interface VaultSecretSummary { path: string; version: number; updatedAt: string }

export interface VaultClient {
  readonly backend: string
  get(path: string, purpose: string): Promise<{ value: string; version: number }>
  /**
   * Stores a new version, creating the secret (and its folders) on first write. With expectedLatest (the
   * latest version read, 0 for none) it fails with 409 if someone added a version since.
   */
  put(path: string, value: string, purpose: string, options?: { type?: SecretType; labels?: Record<string, string>; expectedLatest?: number }): Promise<{ version: number }>
  /** Names and versions under a prefix, never values. */
  list(prefix: string): Promise<VaultSecretSummary[]>
  /**
   * Makes sure the secrets in a folder exist and returns their values: generated the first time, the
   * same stored values after that. Fails with 409, naming each one, when a "provided" secret has no value.
   */
  provision(folder: string, secrets: Record<string, ProvisionEntry>, purpose: string): Promise<Pick<ProvisionResult, 'values' | 'versions' | 'generated'>>
  status(): Promise<{ ok: boolean; detail?: string }>
}

function unavailable(detail: string): never {
  throw new ApiError(`The vault is unavailable: ${detail}`, 503)
}

/** Maps vault client errors onto the Manager's API errors. */
function translate(error: unknown, action: string): never {
  if (!(error instanceof VaultClientError)) throw error
  if (error.status === 0 || error.status >= 500) unavailable(error.message)
  if (error.status === 404) throw new ApiError('Vault secret not found', 404)
  if (error.status === 401 || error.status === 403) throw new ApiError(`The vault refused to ${action}: ${error.message}`, 502)
  throw new ApiError(`The vault could not ${action}: ${error.message}`, error.status === 409 ? 409 : 502)
}

export interface SynergyVaultConfig { url: string; apiKey: string; project: string; fetch?: typeof fetch }

export class SynergyVault implements VaultClient {
  readonly backend = 'synergy-vault'
  private readonly client: SynergyVaultClient
  /** Status checks back every page with a secret field, so they fail fast instead of retrying. */
  private readonly probe: SynergyVaultClient

  constructor(private readonly config: SynergyVaultConfig) {
    const url = new URL(config.url)
    const local = ['localhost', '127.0.0.1', '::1', '[::1]'].includes(url.hostname)
    if (url.protocol !== 'https:' && !(local && url.protocol === 'http:')) throw new Error('VAULT_URL must use HTTPS')
    this.client = new SynergyVaultClient({ url: config.url, apiKey: config.apiKey, project: config.project, timeoutMs: 15_000, fetch: config.fetch })
    this.probe = new SynergyVaultClient({ url: config.url, apiKey: config.apiKey, project: config.project, timeoutMs: 5_000, retries: 0, fetch: config.fetch })
  }

  private ref(path: string) { return { project: this.config.project, path: vaultPath(path) } }

  async get(path: string, purpose: string) {
    try {
      const result = await this.client.call<{ value: string; version: number }>('versions.access', { tenant: this.config.project, path: vaultPath(path), purpose: vaultPurpose(purpose) })
      return { value: result.value, version: result.version }
    } catch (error) { translate(error, 'read the secret') }
  }

  async put(path: string, value: string, purpose: string, options: { type?: SecretType; labels?: Record<string, string>; expectedLatest?: number } = {}) {
    if (typeof value !== 'string' || !value || value.length > 65536) throw new ApiError('Secret values must be 1 to 65,536 characters', 400)
    try {
      const { version } = await this.client.put(this.ref(path), value, vaultPurpose(purpose), options.type ?? 'password', { labels: options.labels, expectedLatest: options.expectedLatest })
      return { version }
    } catch (error) { translate(error, 'save the secret') }
  }

  async provision(folder: string, secrets: Record<string, ProvisionEntry>, purpose: string) {
    const path = vaultPath(`${folder}/x`).slice(0, -2)
    try {
      const { values, versions, generated } = await this.client.provision({ project: this.config.project, path }, secrets, vaultPurpose(purpose))
      return { values, versions, generated }
    } catch (error) {
      // The vault names exactly what a person has to add; pass that on as is.
      if (error instanceof VaultClientError && error.code === 'missing_values') throw new ApiError(error.message, 409)
      translate(error, 'provide the secrets')
    }
  }

  async list(prefix: string) {
    try {
      const secrets = await this.client.list(this.config.project, prefix.replace(/^\/+|\/+$/g, ''))
      return secrets.map(secret => ({ path: secret.path, version: secret.latest ?? 0, updatedAt: secret.updatedAt }))
    } catch (error) {
      if (error instanceof VaultClientError && error.status === 404) return []
      translate(error, 'list secrets')
    }
  }

  async status() {
    if (!(await this.probe.health())) return { ok: false, detail: 'unreachable' }
    try {
      await this.probe.list(this.config.project, 'manager')
      return { ok: true }
    } catch (error) {
      return { ok: false, detail: error instanceof Error ? error.message : 'unavailable' }
    }
  }
}

/** Versioned in-memory backend for tests and local development. */
export class MemoryVault implements VaultClient {
  readonly backend = 'memory'
  readonly versions = new Map<string, string[]>()
  readonly reads: Array<{ path: string; purpose: string }> = []
  readonly labels = new Map<string, Record<string, string>>()
  offline = false

  private check() { if (this.offline) unavailable('offline') }

  async get(path: string, purpose: string) {
    this.check()
    const key = vaultPath(path)
    const history = this.versions.get(key)
    if (!history) throw new ApiError('Vault secret not found', 404)
    this.reads.push({ path: key, purpose: vaultPurpose(purpose) })
    return { value: history[history.length - 1], version: history.length }
  }

  async put(path: string, value: string, purpose: string, options: { labels?: Record<string, string>; expectedLatest?: number } = {}) {
    this.check()
    vaultPurpose(purpose)
    if (typeof value !== 'string' || !value) throw new ApiError('Secret values must be 1 to 65,536 characters', 400)
    const key = vaultPath(path)
    const history = this.versions.get(key) ?? []
    if (options.expectedLatest !== undefined && options.expectedLatest !== history.length) throw new ApiError(`The vault could not save the secret: ${key} changed`, 409)
    history.push(value)
    this.versions.set(key, history)
    if (options.labels) this.labels.set(key, options.labels)
    return { version: history.length }
  }

  async provision(folder: string, secrets: Record<string, ProvisionEntry>, purpose: string) {
    this.check()
    const values: Record<string, string> = {}, versions: Record<string, number> = {}, generated: string[] = [], missing: string[] = []
    for (const [name, entry] of Object.entries(secrets)) {
      const key = vaultPath(`${folder}/${name}`)
      const kind = typeof entry === 'string' ? entry : entry.provided ? 'provided' : entry.generate ?? 'provided'
      if (!this.versions.has(key)) {
        if (kind === 'provided') { missing.push(key); continue }
        const options = typeof entry === 'string' ? {} : entry
        await this.put(key, kind === 'key' ? randomBytes(options.bytes ?? 32).toString('base64url') : generatePassword({ minLength: 12, length: options.length ?? 32, symbols: options.symbols }), purpose, { labels: options.labels })
        generated.push(name)
      }
      const { value, version } = await this.get(key, purpose)
      values[name] = value; versions[name] = version
    }
    if (missing.length) throw new ApiError(`Add these secrets in the vault, then try again: ${missing.join(', ')}`, 409)
    return { values, versions, generated }
  }

  async list(prefix: string) {
    this.check()
    const base = prefix.replace(/^\/+|\/+$/g, '')
    return [...this.versions.entries()].filter(([key]) => !base || key === base || key.startsWith(`${base}/`))
      .map(([path, history]) => ({ path, version: history.length, updatedAt: '' })).sort((a, b) => a.path.localeCompare(b.path))
  }

  async status() { return this.offline ? { ok: false, detail: 'offline' } : { ok: true } }
}

let configured: VaultClient | null | undefined

/** The configured vault, or null when VAULT_ENABLED is not "true". */
export function getVault(): VaultClient | null {
  if (configured !== undefined) return configured
  if (process.env.VAULT_ENABLED !== 'true') return (configured = null)
  const required = ['VAULT_URL', 'VAULT_API_KEY', 'VAULT_PROJECT'] as const
  const missing = required.filter(name => !process.env[name])
  if (missing.length) throw new Error(`VAULT_ENABLED is true but ${missing.join(', ')} ${missing.length === 1 ? 'is' : 'are'} not set`)
  configured = new SynergyVault({ url: process.env.VAULT_URL as string, apiKey: process.env.VAULT_API_KEY as string, project: process.env.VAULT_PROJECT as string })
  return configured
}

/** The configured vault, or a 409 explaining that it is turned off. */
export function requireVault(): VaultClient {
  const vault = getVault()
  if (!vault) throw new ApiError('The vault is not configured for this Manager', 409)
  return vault
}

/** Test hook: replace or reset the configured client. */
export function setVaultForTests(client: VaultClient | null | undefined) { configured = client }
