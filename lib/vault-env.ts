import { ApiError } from './api'
import { parseEnvironmentText } from './environment-text'
import { getVault, type VaultClient } from './vault'
import type { ProvisionEntry } from '@synergyafriq/vault'
import { vaultPath } from './vault-policy'
import { segment } from './vault-sync'

// An application's environment can ask the vault for a value instead of holding it:
//
//   SESSION_SECRET=vault:generate              a 32-character password, made on the first deploy and kept
//   SESSION_SECRET=vault:generate:password:48  the same, 48 characters
//   JWT_SECRET=vault:generate:key              a random key, 32 bytes, base64url (vault:generate:key:64 for 64 bytes)
//   STRIPE_KEY=vault:provided                  a value a person adds once in the vault; the deploy says where
//   SHARED_TOKEN=vault:deployer/shared/<path>  a secret an administrator shares with applications
//   OWN_VALUE=vault:deployer/app-<this app's id>/<path>   one of this application's own secrets
//
// Generated and provided values live at deployer/app-<application id>/<environment>/<NAME> in the Manager's
// vault project. An application may reference only its own folder and deployer/shared/: operators edit
// environments and run consoles, so a reference to another application's folder would hand them that
// application's secrets (and the database passwords the sync keeps under deployer/). The Manager stores only the marker. Each deploy fills in the current value, so a value
// changed in the vault reaches the next deploy, and the secret itself is never kept in the Manager's database.

const GENERATE = /^vault:generate(?::(password|key)(?::(\d{1,3}))?)?$/
const PROVIDED = 'vault:provided'
// References read only the deployer area. servers/, integrations/ and manager/ hold administrator logins and
// tokens that only administrators may read, while operators can edit environments and run app consoles.
const REFERENCE = /^vault:(deployer\/[A-Za-z0-9][A-Za-z0-9/_-]*)$/
const ADMIN_AREA = /^vault:(servers|integrations|manager)\//
// Names a framework builds into browser JavaScript, where every visitor can read the value.
const PUBLIC_NAME = /^(NEXT_PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_|VITE_|REACT_APP_|GATSBY_)/

function editDistance(a: string, b: string) {
  let previous = Array.from({ length: b.length + 1 }, (_, index) => index)
  for (let i = 1; i <= a.length; i++) {
    const current = [i]
    for (let j = 1; j <= b.length; j++) current[j] = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1))
    previous = current
  }
  return previous[b.length]
}

/**
 * Clearly meant as a marker but malformed: "generate" or "provided" off by one letter (or with a bad suffix),
 * or "deployer" without a path. Any other value that starts with "vault:" (a cache prefix such as
 * "vault:sessions" or "vault:providers") is an ordinary value, so existing applications keep working.
 */
function nearMiss(value: string) {
  const word = value.slice('vault:'.length).split(':')[0].toLowerCase()
  return word === 'deployer' || ['generate', 'provided'].some(keyword => editDistance(word, keyword) <= 1)
}

type Marker = { kind: 'provision'; entry: 'password' | 'key' | 'provided'; size?: number } | { kind: 'reference'; path: string }

/** What a value asks of the vault, or null when it is an ordinary value. Malformed markers are refused with a 400. */
export function parseVaultMarker(name: string, value: unknown): Marker | null {
  if (typeof value !== 'string' || !value.startsWith('vault:')) return null
  const generate = GENERATE.exec(value)
  if (generate) return { kind: 'provision', entry: generate[1] === 'key' ? 'key' : 'password', ...(generate[2] ? { size: Number(generate[2]) } : {}) }
  if (value === PROVIDED) return { kind: 'provision', entry: 'provided' }
  const reference = REFERENCE.exec(value)
  if (reference) {
    try { return { kind: 'reference', path: vaultPath(reference[1]) } } catch (error) { throw new ApiError(`${name}: ${(error as Error).message}`, 400) }
  }
  if (ADMIN_AREA.test(value)) throw new ApiError(`${name}: applications can read only secrets under deployer/. Server logins and integration tokens stay with administrators.`, 400)
  if (nearMiss(value)) throw new ApiError(`${name}: "${value.slice(0, 80)}" is not a vault value. Use vault:generate, vault:generate:key, vault:provided or vault:deployer/<path>.`, 400)
  return null
}

/** Every vault marker in an environment, by variable name. Pass the effective environment (after .env.local). */
export function vaultMarkers(environment: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(environment).filter(([name, value]) => parseVaultMarker(name, value)))
}

/** Refuses vault values a browser could read: any in Angular apps, and public-prefixed names elsewhere. */
function refuseExposed(names: string[], projectType: string | null | undefined) {
  const exposed = projectType === 'angular' ? names : names.filter(name => PUBLIC_NAME.test(name))
  if (!exposed.length) return
  throw new ApiError(`${exposed.join(', ')}: ${projectType === 'angular' ? 'browser apps' : 'public variables'} cannot take secrets from the vault, because they are built into browser code that every visitor can read. Keep secrets in the app's backend.`, 400)
}

// $NAME and ${NAME} as dotenv-expand (Next.js, Vite) reads them; \$ is a literal dollar.
const EXPANSION = /(?<!\\)\$\{?([A-Za-z_][A-Za-z0-9_]*)/g

/**
 * Refuses public variables that expand a vault-filled variable. Frameworks expand `$NAME` in .env files from
 * the process environment, where the deploy puts the real value, so NEXT_PUBLIC_X=$DB_PASSWORD would build the
 * secret into browser code even though NEXT_PUBLIC_X holds no marker itself.
 */
function refuseExpansion(entries: Array<[string, string]>, markerNames: Set<string>, projectType: string | null | undefined) {
  if (!markerNames.size) return
  const refs = (value: string) => [...value.matchAll(EXPANSION)].map(match => match[1])
  // Expansion is recursive (DATABASE_URL=...$DB_PASSWORD, then NEXT_PUBLIC_DSN=$DATABASE_URL), so a variable
  // carries a vault value if it expands any variable that does: grow the set until nothing changes.
  const carrying = new Set(markerNames)
  for (let grew = true; grew;) {
    grew = false
    for (const [name, value] of entries) {
      if (!carrying.has(name) && refs(value).some(ref => carrying.has(ref))) { carrying.add(name); grew = true }
    }
  }
  const leaking = new Set<string>()
  for (const [name, value] of entries) {
    if (projectType !== 'angular' && !PUBLIC_NAME.test(name)) continue
    for (const ref of refs(value)) if (carrying.has(ref)) leaking.add(`${name} (uses $${ref})`)
  }
  if (!leaking.size) return
  throw new ApiError(`${[...leaking].join(', ')}: public variables are built into browser code, so they cannot include a value the vault fills in, directly or through another variable. Keep secrets in the app's backend.`, 400)
}

/**
 * Refuses an environment (or .env file) with a malformed vault value, or a vault value a browser could read,
 * when it is saved rather than at the next deploy. Every line of every file is checked, including lines that
 * another file overrides. A 400 names the variable.
 */
export function checkVaultMarkers(environment: Record<string, unknown>, files?: Record<string, string>, projectType?: string | null, appId?: string | null) {
  const names = new Set<string>()
  const entries: Array<[string, string]> = []
  const check = (name: string, value: unknown) => {
    entries.push([name, String(value ?? '')])
    const marker = parseVaultMarker(name, value)
    if (!marker) return
    if (marker.kind === 'reference' && appId) refuseForeignReference(name, marker.path, appId)
    names.add(name)
  }
  for (const [name, value] of Object.entries(environment)) check(name, String(value ?? ''))
  // Line by line, so one line in a syntax this parser does not know cannot hide a marker on another.
  for (const content of Object.values(files ?? {})) for (const line of content.split(/\r?\n/)) {
    let parsed: Record<string, string>
    try { parsed = parseEnvironmentText(line) } catch { continue }
    for (const [name, value] of Object.entries(parsed)) check(name, value)
  }
  refuseExposed([...names], projectType)
  refuseExpansion(entries, names, projectType)
}

/** The deployer/ area every application may read: values an administrator chose to share. */
export const SHARED_VAULT_FOLDER = 'deployer/shared'

/** Whether an application may read a referenced path: its own folder (any environment) or the shared one. */
export function referenceAllowed(appId: string, path: string) {
  return path.startsWith(`${SHARED_VAULT_FOLDER}/`) || path.startsWith(`deployer/app-${appId}/`)
}

function refuseForeignReference(name: string, path: string, appId: string) {
  if (referenceAllowed(appId, path)) return
  throw new ApiError(`${name}: vault:${path} is not this application's. Applications read their own secrets (deployer/app-${appId}/...) and shared ones under ${SHARED_VAULT_FOLDER}/. Ask an administrator to put the value in ${SHARED_VAULT_FOLDER}/.`, 400)
}

/** Values worth hiding in logs, longest first. Very short values would hide ordinary text, so they are left out. */
export function redactableValues(values: Record<string, string>) {
  return [...new Set(Object.values(values).filter(value => value.length >= 6))].sort((a, b) => b.length - a.length)
}

const fingerprint = (markers: Record<string, string>) => JSON.stringify(Object.keys(markers).sort().map(name => [name, markers[name]]))

/**
 * The folder an application's own vault secrets live in: deployer/app-<id>/<environment>. Keyed by the id, not
 * the name, so renaming an application keeps its secrets. The environment's name is part of the path.
 */
export function applicationVaultFolder(app: { id: string; environment_name?: string | null }) {
  return vaultPath(`deployer/app-${app.id}/${segment(app.environment_name || 'production', null)}/x`).slice(0, -2)
}

function provisionEntry(marker: Extract<Marker, { kind: 'provision' }>, labels: Record<string, string>): ProvisionEntry {
  if (marker.entry === 'provided') return { provided: true, labels }
  if (marker.entry === 'key') return { generate: 'key', labels, ...(marker.size ? { bytes: marker.size } : {}) }
  return { generate: 'password', labels, ...(marker.size ? { length: marker.size } : {}) }
}

export interface VaultFill { fingerprint: string; values: Record<string, string> }

/**
 * Fetches every value an application's environment asks the vault for: one provision call for its own
 * secrets (generating them on first use) and one read per reference. Call it before opening a database
 * transaction, with the effective environment; null when it asks for nothing, without touching the vault
 * configuration. Fails with the vault's message, naming what a person still has to add, so a deploy never
 * starts with a secret missing.
 */
export async function resolveVaultEnvironment(app: { id: string; name: string; environment_name?: string | null; project_type?: string | null }, environment: Record<string, string>,
  purpose: string, vault?: VaultClient | null): Promise<VaultFill | null> {
  const markers = vaultMarkers(environment)
  const names = Object.keys(markers)
  if (!names.length) return null
  refuseExposed(names, app.project_type)
  refuseExpansion(Object.entries(environment), new Set(names), app.project_type)
  const client = vault === undefined ? getVault() : vault
  if (!client) throw new ApiError(`This application takes ${names.join(', ')} from the vault, but the vault is not configured for this Manager`, 409)
  const labels = { app: app.name.slice(0, 200), environment: (app.environment_name || 'production').slice(0, 200), managed_by: 'manager' }
  const provision: Record<string, ProvisionEntry> = {}
  const references: Array<[string, string]> = []
  for (const name of names) {
    const marker = parseVaultMarker(name, markers[name])!
    if (marker.kind === 'provision') provision[name] = provisionEntry(marker, labels)
    else {
      // Checked here, before anything is read, as well as when the environment is saved.
      refuseForeignReference(name, marker.path, app.id)
      references.push([name, marker.path])
    }
  }
  const values: Record<string, string> = {}
  if (Object.keys(provision).length) Object.assign(values, (await client.provision(applicationVaultFolder(app), provision, purpose)).values)
  const read = await Promise.all(references.map(async ([name, path]) => [name, (await client.get(path, purpose)).value] as const))
  for (const [name, value] of read) values[name] = value
  return { fingerprint: fingerprint(markers), values }
}

// Single quotes are literal in dotenv, Next.js and phpdotenv: no escapes and no $ expansion.
const literal = (value: string) => !value.includes("'") && !/[\r\n]/.test(value)

/**
 * Puts the fetched values in place of the markers, in the effective environment and in the .env lines that
 * hold those same markers, inside the deploy transaction. Refuses when the markers changed since they were
 * fetched, so a deploy never mixes an old fetch with a newer environment.
 */
export function fillVaultEnvironment(environment: Record<string, string>, files: Record<string, string> | undefined, fill: VaultFill | null) {
  const markers = vaultMarkers(environment)
  if (fingerprint(markers) !== (fill?.fingerprint ?? fingerprint({}))) throw new ApiError('The environment changed while its vault values were being fetched. Deploy again.', 409)
  if (!fill) return { environment, files }
  const filled = Object.fromEntries(Object.entries(environment).map(([name, value]) => [name, name in markers ? fill.values[name] : value]))
  const filledFiles = files && Object.fromEntries(Object.entries(files).map(([file, content]) => [file, content.split(/(\r?\n)/).map(line => {
    const match = /^(\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*)(.*)$/.exec(line)
    if (!match || !(match[2] in markers)) return line
    let value: string | undefined
    try { value = parseEnvironmentText(line)[match[2]] } catch { return line }
    // A value no single-quoted form can hold keeps its marker line: no double-quoted form reads back the same
    // in every parser. The environment variable carries the value, and environment variables beat .env files.
    if (value !== markers[match[2]] || !literal(fill.values[match[2]])) return line
    return `${match[1]}'${fill.values[match[2]]}'`
  }).join('')]))
  return { environment: filled, files: filledFiles }
}
