import { ApiError } from './api'
import { parseEnvironmentText } from './environment-text'
import { getVault, type VaultClient } from './vault'
import type { ProvisionEntry } from '@synergyafriq/vault'
import { vaultPath } from './vault-policy'
import { segment } from './vault-sync'

// An application's environment can ask the vault for a value instead of holding it:
//
//   DB_PASSWORD=vault:generate                 a 32-character password, made on the first deploy and kept
//   DB_PASSWORD=vault:generate:password:48     the same, 48 characters
//   JWT_SECRET=vault:generate:key              a random key, 32 bytes, base64url (vault:generate:key:64 for 64 bytes)
//   STRIPE_KEY=vault:provided                  a value a person adds once in the vault; the deploy says where
//   DATABASE_PASSWORD=vault:servers/acme-sql-01-1a2b3c4d/databases/payroll-5e6f7a8b/password
//                                              any existing vault secret, such as one the Manager copied there
//
// Generated and provided values live at deployer/<app>/<environment>/<NAME> in the Manager's vault project.
// The Manager stores only the marker. Each deploy fills in the current value, so a value changed in the
// vault reaches the next deploy, and the secret itself is never kept in the Manager's database.

const GENERATE = /^vault:generate(?::(password|key)(?::(\d{1,3}))?)?$/
const PROVIDED = 'vault:provided'
const REFERENCE = /^vault:([A-Za-z0-9][A-Za-z0-9/_-]*)$/

type Marker = { kind: 'provision'; entry: ProvisionEntry } | { kind: 'reference'; path: string }

/** What a value asks of the vault, or null when it is an ordinary value. */
export function parseVaultMarker(name: string, value: unknown): Marker | null {
  if (typeof value !== 'string' || !value.startsWith('vault:')) return null
  const generate = GENERATE.exec(value)
  if (generate) {
    const size = generate[2] ? Number(generate[2]) : undefined
    return { kind: 'provision', entry: generate[1] === 'key' ? { generate: 'key', ...(size ? { bytes: size } : {}) } : { generate: 'password', ...(size ? { length: size } : {}) } }
  }
  if (value === PROVIDED) return { kind: 'provision', entry: 'provided' }
  const reference = REFERENCE.exec(value)
  if (reference && reference[1].includes('/')) {
    try { return { kind: 'reference', path: vaultPath(reference[1]) } } catch (error) { throw new ApiError(`${name}: ${(error as Error).message}`, 400) }
  }
  throw new ApiError(`${name}: "${value.slice(0, 80)}" is not a vault value. Use vault:generate, vault:generate:key, vault:provided or vault:<path>.`, 400)
}

/** Every vault marker in an environment and its .env files, by variable name. */
export function vaultMarkers(environment: Record<string, string>, files?: Record<string, string>): Record<string, string> {
  const markers: Record<string, string> = {}
  const add = (name: string, value: unknown) => {
    if (!parseVaultMarker(name, value)) return
    if (markers[name] !== undefined && markers[name] !== value) throw new ApiError(`${name} asks the vault for different values in different .env files. Use one.`, 400)
    markers[name] = value as string
  }
  for (const [name, value] of Object.entries(environment)) add(name, value)
  // Line by line, so one line in a syntax this parser does not know cannot hide a marker on another.
  for (const content of Object.values(files ?? {})) for (const line of content.split(/\r?\n/)) {
    let parsed: Record<string, string>
    try { parsed = parseEnvironmentText(line) } catch { continue }
    for (const [name, value] of Object.entries(parsed)) add(name, value)
  }
  return markers
}

// Angular builds run in the browser: any value they are given ships to every visitor.
function refuseBrowserApp(names: string[], projectType: string | null | undefined) {
  if (projectType === 'angular' && names.length) {
    throw new ApiError(`${names.join(', ')}: browser apps cannot take secrets from the vault, because every visitor could read them. Keep secrets in the app's backend.`, 400)
  }
}

/**
 * Refuses an environment (or .env file) whose vault values are malformed, or that asks for secrets in a
 * browser app, when it is saved rather than at the next deploy. A 400 names the variable and the forms that work.
 */
export function checkVaultMarkers(environment: Record<string, unknown>, files?: Record<string, string>, projectType?: string | null) {
  const plain = Object.fromEntries(Object.entries(environment).map(([name, value]) => [name, String(value ?? '')]))
  refuseBrowserApp(Object.keys(vaultMarkers(plain, files)), projectType)
}

const fingerprint = (markers: Record<string, string>) => JSON.stringify(Object.keys(markers).sort().map(name => [name, markers[name]]))

/** The folder an application's own vault secrets live in: deployer/<app>/<environment>. */
export function applicationVaultFolder(app: { id: string; name: string; environment_name?: string | null }) {
  const environment = segment(app.environment_name || 'production', null)
  return vaultPath(`deployer/${segment(app.name, app.id)}/${environment}/x`).slice(0, -2)
}

export interface VaultFill { fingerprint: string; values: Record<string, string> }

/**
 * Fetches every value an application's environment asks the vault for: one provision call for its own
 * secrets (generating them on first use) and one read per reference. Call it before opening a database
 * transaction; null when the environment asks for nothing. Fails with the vault's message, naming what a
 * person still has to add, so a deploy never starts with a secret missing.
 */
export async function resolveVaultEnvironment(app: { id: string; name: string; environment_name?: string | null; project_type?: string | null }, environment: Record<string, string>,
  files: Record<string, string> | undefined, purpose: string, vault: VaultClient | null = getVault()): Promise<VaultFill | null> {
  const markers = vaultMarkers(environment, files)
  const names = Object.keys(markers)
  if (!names.length) return null
  refuseBrowserApp(names, app.project_type)
  if (!vault) throw new ApiError(`This application takes ${names.join(', ')} from the vault, but the vault is not configured for this Manager`, 409)
  const provision: Record<string, ProvisionEntry> = {}
  const references: Array<[string, string]> = []
  for (const name of names) {
    const marker = parseVaultMarker(name, markers[name])!
    if (marker.kind === 'provision') provision[name] = marker.entry
    else references.push([name, marker.path])
  }
  const values: Record<string, string> = {}
  if (Object.keys(provision).length) Object.assign(values, (await vault.provision(applicationVaultFolder(app), provision, purpose)).values)
  const read = await Promise.all(references.map(async ([name, path]) => [name, (await vault.get(path, purpose)).value] as const))
  for (const [name, value] of read) values[name] = value
  return { fingerprint: fingerprint(markers), values }
}

/**
 * Puts the fetched values in place of the markers, in the environment and in its .env files, inside the
 * deploy transaction. Refuses when the markers changed since they were fetched, so a deploy never mixes
 * an old fetch with a newer environment.
 */
export function fillVaultEnvironment(environment: Record<string, string>, files: Record<string, string> | undefined, fill: VaultFill | null) {
  const markers = vaultMarkers(environment, files)
  if (fingerprint(markers) !== (fill?.fingerprint ?? fingerprint({}))) throw new ApiError('The environment changed while its vault values were being fetched. Deploy again.', 409)
  if (!fill) return { environment, files }
  const filled = Object.fromEntries(Object.entries(environment).map(([name, value]) => [name, name in markers ? fill.values[name] : value]))
  const filledFiles = files && Object.fromEntries(Object.entries(files).map(([file, content]) => [file, content.split(/(\r?\n)/).map(line => {
    const match = /^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)(.*)$/.exec(line)
    if (!match || !(match[2] in markers)) return line
    let value: string | undefined
    try { value = parseEnvironmentText(line)[match[2]] } catch { return line }
    return value === markers[match[2]] ? `${match[1]}${JSON.stringify(fill.values[match[2]])}` : line
  }).join('')]))
  return { environment: filled, files: filledFiles }
}
