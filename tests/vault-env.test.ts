import assert from 'node:assert/strict'
import test from 'node:test'

process.env.MANAGER_ENCRYPTION_KEY ||= 'test-only-manager-encryption-key'

import { ApiError } from '../lib/api'
import { MemoryVault } from '../lib/vault'
import { applicationVaultFolder, checkVaultMarkers, fillVaultEnvironment, parseVaultMarker, resolveVaultEnvironment, vaultMarkers } from '../lib/vault-env'

const app = { id: '5e6f7a8b-1111-2222-3333-444444444444', name: 'Payroll API', environment_name: 'Production' }
const folder = 'deployer/payroll-api-5e6f7a8b/production'

const status = async (promise: Promise<unknown>) => {
  try { await promise; return 'ok' } catch (error) { if (error instanceof ApiError) return `${error.status}: ${error.message}`; throw error }
}

test('markers: generate, provided and references parse; anything else starting with vault: is refused', () => {
  assert.deepEqual(parseVaultMarker('A', 'vault:generate'), { kind: 'provision', entry: { generate: 'password' } })
  assert.deepEqual(parseVaultMarker('A', 'vault:generate:password:48'), { kind: 'provision', entry: { generate: 'password', length: 48 } })
  assert.deepEqual(parseVaultMarker('A', 'vault:generate:key:64'), { kind: 'provision', entry: { generate: 'key', bytes: 64 } })
  assert.deepEqual(parseVaultMarker('A', 'vault:provided'), { kind: 'provision', entry: 'provided' })
  assert.deepEqual(parseVaultMarker('A', 'vault:servers/acme/databases/payroll/password'), { kind: 'reference', path: 'servers/acme/databases/payroll/password' })
  assert.equal(parseVaultMarker('A', 'postgres://user:pw@host/db'), null)
  assert.equal(parseVaultMarker('A', ''), null)
  assert.throws(() => parseVaultMarker('A', 'vault:generte'), /not a vault value/)
  assert.throws(() => parseVaultMarker('A', 'vault:elsewhere/x'), /Vault paths start with/)
  assert.equal(applicationVaultFolder(app), folder)
  assert.equal(applicationVaultFolder({ id: app.id, name: 'Payroll API' }), 'deployer/payroll-api-5e6f7a8b/production', 'production by default')
})

test('a deploy generates once, then gets the same values; provided values must be added first', async () => {
  const vault = new MemoryVault()
  const environment = { NODE_ENV: 'production', DB_PASSWORD: 'vault:generate', JWT_SECRET: 'vault:generate:key:64', STRIPE_KEY: 'vault:provided' }
  const first = await status(resolveVaultEnvironment(app, environment, undefined, 'deploy Payroll API', vault))
  assert.match(first, /^409: .*deployer\/payroll-api-5e6f7a8b\/production\/STRIPE_KEY/, 'the deploy names what to add')
  await vault.put(`${folder}/STRIPE_KEY`, 'sk_live_x', 'pasted from Stripe')
  const fill = await resolveVaultEnvironment(app, environment, undefined, 'deploy Payroll API', vault)
  assert.ok(fill)
  assert.equal(fill.values.DB_PASSWORD.length, 32)
  assert.equal(Buffer.from(fill.values.JWT_SECRET, 'base64url').length, 64)
  assert.equal(fill.values.STRIPE_KEY, 'sk_live_x')
  const again = await resolveVaultEnvironment(app, environment, undefined, 'deploy Payroll API', vault)
  assert.deepEqual(again?.values, fill.values, 'later deploys reuse the stored values')
  const { environment: filled } = fillVaultEnvironment(environment, undefined, fill)
  assert.deepEqual(filled, { NODE_ENV: 'production', ...fill.values })
})

test('references read existing secrets; .env files are filled line by line and keep their comments', async () => {
  const vault = new MemoryVault()
  await vault.put('servers/acme/databases/payroll/password', 'db-pass', 'copied by the Manager')
  const environment = { DATABASE_PASSWORD: 'vault:servers/acme/databases/payroll/password', APP_KEY: 'vault:generate' }
  const files = { '.env': '# database\nDATABASE_PASSWORD="vault:servers/acme/databases/payroll/password"\nexport APP_KEY=vault:generate\nPLAIN=1\n', '.env.local': '' }
  const fill = (await resolveVaultEnvironment(app, environment, files, 'deploy', vault))!
  const result = fillVaultEnvironment(environment, files, fill)
  assert.equal(result.environment.DATABASE_PASSWORD, 'db-pass')
  assert.equal(result.files!['.env'], `# database\nDATABASE_PASSWORD="db-pass"\nexport APP_KEY=${JSON.stringify(fill.values.APP_KEY)}\nPLAIN=1\n`)
  assert.equal(vault.reads.filter(read => read.path === 'servers/acme/databases/payroll/password').length, 1)
})

test('nothing asked of the vault means no calls; a changed environment or an unconfigured vault stops the deploy', async () => {
  const vault = new MemoryVault()
  assert.equal(await resolveVaultEnvironment(app, { A: '1' }, undefined, 'deploy', vault), null)
  assert.deepEqual(fillVaultEnvironment({ A: '1' }, undefined, null).environment, { A: '1' })
  assert.match(await status(resolveVaultEnvironment(app, { A: 'vault:generate' }, undefined, 'deploy', null)), /^409: .*not configured/)
  const fill = await resolveVaultEnvironment(app, { A: 'vault:generate' }, undefined, 'deploy', vault)
  assert.throws(() => fillVaultEnvironment({ A: 'vault:generate', B: 'vault:generate' }, undefined, fill), /changed while/)
  assert.throws(() => fillVaultEnvironment({ A: 'vault:generate' }, undefined, null), /changed while/)
  assert.throws(() => vaultMarkers({ A: 'vault:generate' }, { '.env': 'A=vault:provided' }), /different values/)
  vault.offline = true
  assert.match(await status(resolveVaultEnvironment(app, { A: 'vault:generate' }, undefined, 'deploy', vault)), /^503: The vault is unavailable/)
})

test('saving refuses malformed markers and secrets in browser apps; other values save as before', async () => {
  assert.doesNotThrow(() => checkVaultMarkers({ A: '1', B: 'vault:generate' }))
  assert.throws(() => checkVaultMarkers({ DB_PASSWORD: 'vault:genrate' }), (error: ApiError) => error.status === 400 && /DB_PASSWORD/.test(error.message))
  assert.throws(() => checkVaultMarkers({}, { '.env': 'A=1\nB="vault:nope"' }), /B: /)
  assert.throws(() => checkVaultMarkers({ API_KEY: 'vault:provided' }, undefined, 'angular'), /browser apps/)
  assert.doesNotThrow(() => checkVaultMarkers({ API_URL: 'https://api.example.com' }, undefined, 'angular'))
  assert.match(await status(resolveVaultEnvironment({ ...app, project_type: 'angular' }, { K: 'vault:generate' }, undefined, 'deploy', new MemoryVault())), /^400: .*browser apps/)
})

test('a line this parser cannot read does not hide markers on other lines', () => {
  const files = { '.env': 'WEIRD=\'unterminated\nKEY=vault:generate:key\n' }
  assert.deepEqual(vaultMarkers({}, files), { KEY: 'vault:generate:key' })
  const filled = fillVaultEnvironment({}, files, { fingerprint: JSON.stringify([['KEY', 'vault:generate:key']]), values: { KEY: 'k' } })
  assert.equal(filled.files!['.env'], 'WEIRD=\'unterminated\nKEY="k"\n')
})
