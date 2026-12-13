import assert from 'node:assert/strict'
import test from 'node:test'

process.env.MANAGER_ENCRYPTION_KEY ||= 'test-only-manager-encryption-key'

import { ApiError } from '../lib/api'
import { MemoryVault, setVaultForTests } from '../lib/vault'
import { applicationVaultFolder, checkVaultMarkers, fillVaultEnvironment, parseVaultMarker, redactableValues, referenceAllowed, resolveVaultEnvironment, vaultMarkers } from '../lib/vault-env'

const app = { id: '5e6f7a8b-1111-2222-3333-444444444444', name: 'Payroll API', environment_name: 'Production' }
const folder = 'deployer/app-5e6f7a8b-1111-2222-3333-444444444444/production'

const status = async (promise: Promise<unknown>) => {
  try { await promise; return 'ok' } catch (error) { if (error instanceof ApiError) return `${error.status}: ${error.message}`; throw error }
}

test('markers: generate, provided and deployer references parse; other vault: values stay ordinary', () => {
  assert.deepEqual(parseVaultMarker('A', 'vault:generate'), { kind: 'provision', entry: 'password' })
  assert.deepEqual(parseVaultMarker('A', 'vault:generate:password:48'), { kind: 'provision', entry: 'password', size: 48 })
  assert.deepEqual(parseVaultMarker('A', 'vault:generate:key:64'), { kind: 'provision', entry: 'key', size: 64 })
  assert.deepEqual(parseVaultMarker('A', 'vault:provided'), { kind: 'provision', entry: 'provided' })
  assert.deepEqual(parseVaultMarker('A', 'vault:deployer/app-x/production/TOKEN'), { kind: 'reference', path: 'deployer/app-x/production/TOKEN' })
  // Existing values that merely start with "vault:" keep working, with or without a vault.
  for (const plain of ['vault:', 'vault:sessions', 'vault:cache:v2', 'vault:providers', 'vault:general', 'vault:deployer-cache:v2', 'postgres://user:pw@host/db', '']) assert.equal(parseVaultMarker('A', plain), null, plain)
  // Obvious misspellings are refused rather than shipped as the literal text.
  for (const typo of ['vault:genrate', 'vault:generate:pasword', 'vault:provded', 'vault:deployer']) assert.throws(() => parseVaultMarker('A', typo), /not a vault value/)
})

test('references cannot reach administrator-only areas', () => {
  for (const path of ['servers/acme/connections/main/admin', 'integrations/git/main/token', 'manager/database-servers/x/admin']) {
    assert.throws(() => parseVaultMarker('X', `vault:${path}`), (error: ApiError) => error.status === 400 && /only secrets under deployer/.test(error.message))
  }
  assert.throws(() => checkVaultMarkers({ X: 'vault:servers/acme/connections/main/admin' }), /only secrets under deployer/)
})

test('the folder is keyed by the application id, so renaming keeps its secrets', () => {
  assert.equal(applicationVaultFolder(app), folder)
  assert.equal(applicationVaultFolder({ ...app, name: 'Renamed' } as typeof app), folder)
  assert.equal(applicationVaultFolder({ id: app.id }), folder, 'production by default')
})

test('a deploy generates once, then gets the same values; provided values must be added first', async () => {
  const vault = new MemoryVault()
  const environment = { NODE_ENV: 'production', SESSION_SECRET: 'vault:generate', JWT_SECRET: 'vault:generate:key:64', STRIPE_KEY: 'vault:provided' }
  assert.match(await status(resolveVaultEnvironment(app, environment, 'deploy Payroll API', vault)), new RegExp(`^409: .*${folder}/STRIPE_KEY`), 'the deploy names what to add')
  await vault.put(`${folder}/STRIPE_KEY`, 'sk_live_x', 'pasted from Stripe')
  const fill = (await resolveVaultEnvironment(app, environment, 'deploy Payroll API', vault))!
  assert.equal(fill.values.SESSION_SECRET.length, 32)
  assert.equal(Buffer.from(fill.values.JWT_SECRET, 'base64url').length, 64)
  assert.equal(fill.values.STRIPE_KEY, 'sk_live_x')
  assert.deepEqual((await resolveVaultEnvironment(app, environment, 'deploy Payroll API', vault))?.values, fill.values, 'later deploys reuse the stored values')
  assert.deepEqual(vault.labels.get(`${folder}/SESSION_SECRET`), { app: 'Payroll API', environment: 'Production', managed_by: 'manager' }, 'the vault shows which app a secret belongs to')
  assert.deepEqual(fillVaultEnvironment(environment, undefined, fill).environment, { NODE_ENV: 'production', ...fill.values })
})

test('references read shared deployer secrets; .env files are filled with literal quoting and keep comments', async () => {
  const vault = new MemoryVault()
  await vault.put('deployer/shared/production/TOKEN', `p$HOME"x`, 'seed')
  const environment = { SHARED_TOKEN: 'vault:deployer/shared/production/TOKEN', APP_KEY: 'vault:generate', PLAIN: '1' }
  const files = { '.env': '# app\nSHARED_TOKEN="vault:deployer/shared/production/TOKEN"\nexport APP_KEY=vault:generate\nPLAIN=1\n', '.env.local': '' }
  const fill = (await resolveVaultEnvironment(app, environment, 'deploy', vault))!
  const result = fillVaultEnvironment(environment, files, fill)
  assert.equal(result.environment.SHARED_TOKEN, `p$HOME"x`)
  assert.equal(result.files!['.env'], `# app\nSHARED_TOKEN='p$HOME"x'\nexport APP_KEY='${fill.values.APP_KEY}'\nPLAIN=1\n`, 'single quotes: no escapes and no $ expansion')
  // A value no single-quoted form can hold keeps its marker line; the environment variable carries it.
  await vault.put('deployer/shared/production/TOKEN', `it's$HOME\\x`, 'rotate')
  const again = (await resolveVaultEnvironment(app, environment, 'deploy', vault))!
  const filledAgain = fillVaultEnvironment(environment, files, again)
  assert.match(filledAgain.files!['.env'], /^SHARED_TOKEN="vault:deployer\/shared\/production\/TOKEN"$/m)
  assert.equal(filledAgain.environment.SHARED_TOKEN, `it's$HOME\\x`)
})

test('.env.local overrides a .env marker: the effective value is kept and nothing is fetched', async () => {
  const vault = new MemoryVault()
  const files = { '.env': 'SESSION_SECRET=vault:generate\n', '.env.local': 'SESSION_SECRET=my-real-local-value\n' }
  const effective = { SESSION_SECRET: 'my-real-local-value' }
  assert.equal(await resolveVaultEnvironment(app, effective, 'deploy', vault), null)
  const result = fillVaultEnvironment(effective, files, null)
  assert.equal(result.environment.SESSION_SECRET, 'my-real-local-value')
  assert.equal(vault.versions.size, 0, 'no secret was generated for an overridden marker')
})

test('saving checks every line, refuses browser-readable secrets, and allows overrides', () => {
  assert.doesNotThrow(() => checkVaultMarkers({ A: '1', B: 'vault:generate', C: 'vault:sessions' }))
  assert.throws(() => checkVaultMarkers({ DB_PASSWORD: 'vault:genrate' }), (error: ApiError) => error.status === 400 && /DB_PASSWORD/.test(error.message))
  assert.throws(() => checkVaultMarkers({}, { '.env': "WEIRD='unterminated\nB=\"vault:provded\"" }), /B: /, 'a line the parser cannot read does not hide others')
  assert.doesNotThrow(() => checkVaultMarkers({}, { '.env': 'A=vault:generate', '.env.local': 'A=vault:provided' }), 'one file may override another')
  assert.throws(() => checkVaultMarkers({ API_KEY: 'vault:provided' }, undefined, 'angular'), /browser apps/)
  assert.doesNotThrow(() => checkVaultMarkers({ PUBLIC_KEY_PEM: 'vault:provided', PUBLIC_WEBHOOK_SECRET: 'vault:generate' }, undefined, 'node'), 'a bare PUBLIC_ prefix stays on the server')
  for (const name of ['NEXT_PUBLIC_MAPS_KEY', 'VITE_TOKEN', 'REACT_APP_KEY', 'GATSBY_KEY']) assert.throws(() => checkVaultMarkers({ [name]: 'vault:provided' }, undefined, 'next'), /public variables/)
  assert.doesNotThrow(() => checkVaultMarkers({ NEXT_PUBLIC_API_URL: 'https://api.example.com' }, undefined, 'next'))
  assert.doesNotThrow(() => checkVaultMarkers({ API_URL: 'https://api.example.com' }, undefined, 'angular'))
})

test('no markers means no vault access at all, even with a broken vault configuration', async () => {
  const saved = { ...process.env }
  Object.assign(process.env, { VAULT_ENABLED: 'true' }); delete process.env.VAULT_PROJECT
  setVaultForTests(undefined)
  try {
    assert.equal(await resolveVaultEnvironment(app, { A: '1', B: 'vault:sessions' }, 'deploy'), null, 'plain environments never touch the vault configuration')
    await assert.rejects(resolveVaultEnvironment(app, { A: 'vault:generate' }, 'deploy'), /VAULT_ENABLED is true but/)
  } finally { process.env = saved; setVaultForTests(undefined) }
})

test('a changed environment, an unconfigured vault or an offline vault stops the deploy', async () => {
  const vault = new MemoryVault()
  assert.match(await status(resolveVaultEnvironment(app, { A: 'vault:generate' }, 'deploy', null)), /^409: .*not configured/)
  assert.match(await status(resolveVaultEnvironment({ ...app, project_type: 'angular' }, { K: 'vault:generate' }, 'deploy', vault)), /^400: .*browser apps/)
  const fill = await resolveVaultEnvironment(app, { A: 'vault:generate' }, 'deploy', vault)
  assert.throws(() => fillVaultEnvironment({ A: 'vault:generate', B: 'vault:generate' }, undefined, fill), /changed while/)
  assert.throws(() => fillVaultEnvironment({ A: 'vault:generate' }, undefined, null), /changed while/)
  assert.deepEqual(vaultMarkers({ A: 'vault:generate', B: 'x' }), { A: 'vault:generate' })
  vault.offline = true
  assert.match(await status(resolveVaultEnvironment(app, { A: 'vault:generate' }, 'deploy', vault)), /^503: The vault is unavailable/)
})

test("an application cannot reference another application's secrets, at save or at deploy", async () => {
  const vault = new MemoryVault()
  const other = 'deployer/app-99999999-1111-2222-3333-444444444444/production/DB_PASSWORD'
  await vault.put(other, 'someone-elses-password', 'seed')
  await vault.put(`${folder}/OWN`, 'mine', 'seed')
  assert.match(await status(resolveVaultEnvironment(app, { STOLEN: `vault:${other}` }, 'deploy', vault)), /^400: STOLEN: .*not this application's/)
  assert.match(await status(resolveVaultEnvironment(app, { LEGACY: 'vault:deployer/payroll-api-5e6f7a8b/database/password' }, 'deploy', vault)), /^400: LEGACY/, 'synced database passwords are not shared either')
  assert.throws(() => checkVaultMarkers({ STOLEN: `vault:${other}` }, undefined, 'node', app.id), /not this application's/)
  assert.throws(() => checkVaultMarkers({}, { '.env': `STOLEN=vault:${other}\n` }, 'node', app.id), /STOLEN/)
  assert.equal((await resolveVaultEnvironment(app, { OWN: `vault:${folder}/OWN` }, 'deploy', vault))?.values.OWN, 'mine', 'its own folder is fine')
  assert.ok(referenceAllowed(app.id, 'deployer/shared/x/TOKEN'))
  assert.ok(!referenceAllowed(app.id, 'deployer/sharedx/TOKEN'), 'only the shared folder itself')
  assert.ok(!referenceAllowed(app.id, `deployer/app-${app.id}x/production/K`), 'not an id that merely starts the same')
})

test('values hidden in logs: longest first, short ones left alone', () => {
  assert.deepEqual(redactableValues({ A: 'short', B: 'a-much-longer-secret', C: 'medium1', D: 'medium1' }), ['a-much-longer-secret', 'medium1'])
})

test('public variables cannot expand a variable the vault fills in', async () => {
  assert.throws(() => checkVaultMarkers({ DB_PASSWORD: 'vault:generate', NEXT_PUBLIC_DSN: 'postgres://app:$DB_PASSWORD@db/app' }, undefined, 'next'), /NEXT_PUBLIC_DSN \(uses \$DB_PASSWORD\)/)
  assert.throws(() => checkVaultMarkers({}, { '.env': 'SECRET=vault:provided\nVITE_KEY=${SECRET}\n' }, 'vite'), /VITE_KEY/)
  assert.doesNotThrow(() => checkVaultMarkers({ DB_PASSWORD: 'vault:generate', DATABASE_URL: 'postgres://app:$DB_PASSWORD@db/app', NEXT_PUBLIC_HOST: '$HOSTNAME' }, undefined, 'next'), 'server variables and non-vault expansions are fine')
  assert.doesNotThrow(() => checkVaultMarkers({ DB_PASSWORD: 'vault:generate', NEXT_PUBLIC_PRICE: '\\$DB_PASSWORD' }, undefined, 'next'), 'an escaped dollar is literal')
  assert.match(await status(resolveVaultEnvironment({ ...app, project_type: 'next' }, { TOKEN: 'vault:generate', NEXT_PUBLIC_TOKEN: '$TOKEN' }, 'deploy', new MemoryVault())), /^400: NEXT_PUBLIC_TOKEN/, 'checked again at deploy')
})

test('a public variable cannot reach a vault value through another variable', async () => {
  const env = { DB_PASSWORD: 'vault:generate', DATABASE_URL: 'postgres://app:$DB_PASSWORD@db/app', DSN: '${DATABASE_URL}', NEXT_PUBLIC_DSN: '$DSN' }
  assert.throws(() => checkVaultMarkers(env, undefined, 'next'), /NEXT_PUBLIC_DSN \(uses \$DSN\)/)
  assert.match(await status(resolveVaultEnvironment({ ...app, project_type: 'next' }, env, 'deploy', new MemoryVault())), /^400: NEXT_PUBLIC_DSN/)
})
