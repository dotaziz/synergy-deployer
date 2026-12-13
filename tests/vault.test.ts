import assert from 'node:assert/strict'
import test from 'node:test'

process.env.MANAGER_ENCRYPTION_KEY ||= 'test-only-manager-encryption-key'

import { decryptSecret, encryptSecret, tagSecret, vaultTag } from '../lib/secret-crypto'
import { MemoryVault, SynergyVault } from '../lib/vault'
import { SOURCES, envText, jsonPassword, segment } from '../lib/vault-sync'
import { vaultPath } from '../lib/vault-policy'

test('vault-tagged values still decrypt, so existing readers keep working', () => {
  const ciphertext = encryptSecret('s3cret-database-password')
  const tagged = tagSecret('servers/acme-sql-01-1a2b3c4d/databases/payroll-5e6f7a8b/password', 3, ciphertext)
  assert.equal(decryptSecret(tagged), 's3cret-database-password')
  assert.equal(decryptSecret(ciphertext), 's3cret-database-password', 'untagged values are unchanged')
  assert.deepEqual(vaultTag(tagged), { path: 'servers/acme-sql-01-1a2b3c4d/databases/payroll-5e6f7a8b/password', version: 3, ciphertext })
  assert.equal(vaultTag(ciphertext), null)
  assert.throws(() => tagSecret('bad path', 1, ciphertext))
  assert.throws(() => tagSecret('servers/x/y', 0, ciphertext))
})

test('every sync source writes readable, valid vault paths in the right area', () => {
  assert.equal(segment('Acme SQL 01', '1a2b3c4d-0000-0000-0000-000000000000'), 'acme-sql-01-1a2b3c4d')
  assert.equal(segment('', 'abc'), 'abc')
  const row = {
    id: '5e6f7a8b-1111-2222-3333-444444444444', server_id: '1a2b3c4d-0000-0000-0000-000000000000', server_name: 'Acme SQL 01', name: 'primary',
    database_name: 'payroll_db', username: 'payroll', provider: 'postgresql', host: '10.0.0.4', project_name: 'Payroll API', slug: 'payroll-api',
    role_name: 'payroll', account_login: 'synergy-bot', environment_name: 'production',
  }
  const areas = new Set<string>()
  for (const source of SOURCES) {
    const path = source.path(row)
    assert.equal(vaultPath(path), path, `${source.label} paths pass the Manager's vault rules`)
    areas.add(path.split('/')[0])
    assert.equal(source.labels(row).managed_by, 'manager', `${source.label} is labelled as Manager-owned`)
    assert.match(source.select, /\$1/, `${source.label} takes the server filter`)
    if (source.select.includes('server_id = $1')) assert.ok(path.startsWith('servers/acme-sql-01-1a2b3c4d/'), `${source.label} lives under its server`)
  }
  assert.deepEqual([...areas].sort(), ['deployer', 'integrations', 'manager', 'servers'])
  assert.equal(SOURCES[0].path(row), 'servers/acme-sql-01-1a2b3c4d/databases/payroll-db-5e6f7a8b/password')
  assert.ok(!SOURCES.some(source => source.column === 'webhook_ciphertext'), 'webhook secrets are never tagged: their ciphertext is hashed to verify pushes')
})

test('app environments are stored in the vault as readable .env text', () => {
  assert.equal(envText('{"B":"two words","A":"1","C":"say \\"hi\\""}'), 'A=1\nB="two words"\nC="say \\"hi\\""\n')
  assert.equal(envText('{}'), '', 'an empty environment is not copied')
  assert.equal(envText('{"VAULT_MASTER_KEY":"k","SMTP_HOST":"mail"}'), '', 'a deployed vault\'s own master key is never stored in the vault')
})

test('stored connection JSON is copied as just its password', () => {
  assert.equal(jsonPassword('{"provider":"postgresql","host":"127.0.0.1","username":"app_1","password":"s3cret","mode":"existing"}'), 's3cret')
  assert.equal(jsonPassword('{"username":"app_1"}'), '', 'nothing is copied without a password')
  const guided = SOURCES.find(source => source.column === 'database_ciphertext')
  assert.match(guided!.select, /status' = 'ready'/, 'pending database attempts are never copied')
  assert.match(guided!.select, /storage_catalog_enabled/, 'apps moved to the Storage catalog are not copied twice')
  assert.match(SOURCES.find(source => source.column === 'credentials_ciphertext')!.select, /status = 'success'/, 'only completed installs are copied')
})

/** A fake Synergy Vault API that records calls. */
function fakeVault(handler: (operation: string, body: any) => { status?: number; body: unknown }) {
  const calls: Array<{ operation: string; body: any; auth: string | null }> = []
  const fetchImpl = (async (input: string | URL, init?: RequestInit) => {
    const url = String(input)
    if (url.endsWith('/api/health')) return new Response('{"ok":true}', { status: 200 })
    const operation = url.split('/api/v1/')[1]
    const body = JSON.parse(String(init?.body ?? '{}'))
    calls.push({ operation, body, auth: new Headers(init?.headers).get('authorization') })
    const result = handler(operation, body)
    return new Response(JSON.stringify(result.body), { status: result.status ?? 200, headers: { 'Content-Type': 'application/json' } })
  }) as typeof fetch
  return { calls, vault: new SynergyVault({ url: 'http://localhost:4100', apiKey: 'svk_test', project: 'synergy', fetch: fetchImpl }) }
}

test('the Synergy Vault adapter creates if missing, stores, reads and maps errors', async () => {
  const { calls, vault } = fakeVault((operation, body) => {
    if (operation === 'secrets.ensure') return { body: { created: true, path: body.path } }
    if (operation === 'versions.add') return { body: { version: 4, etag: 'e' } }
    if (operation === 'versions.access') return body.path.endsWith('missing') ? { status: 404, body: { error: { code: 'not_found', message: 'Secret not found' } } } : { body: { value: 'v', version: 4 } }
    if (operation === 'secrets.list') return { status: 503, body: { error: { code: 'internal', message: 'down' } } }
    return { status: 400, body: { error: { code: 'bad', message: 'unexpected' } } }
  })
  assert.deepEqual(await vault.put('servers/a/databases/b/password', 'secret', 'store it', { labels: { server: 'a' } }), { version: 4 })
  assert.deepEqual(calls.map(call => call.operation), ['secrets.ensure', 'versions.add'])
  assert.equal(calls[0].body.tenant, 'synergy')
  assert.deepEqual(calls[0].body.labels, { server: 'a' })
  assert.equal(calls[0].auth, 'Bearer svk_test')
  assert.deepEqual(await vault.get('servers/a/databases/b/password', 'deploy'), { value: 'v', version: 4 })
  await assert.rejects(vault.get('servers/a/databases/b/missing', 'deploy'), (error: any) => error.status === 404)
  await assert.rejects(vault.list('servers'), (error: any) => error.status === 503)
  await assert.rejects(vault.put('nowhere/x', 'v', 'store it'), /Vault paths start with/)
  assert.throws(() => new SynergyVault({ url: 'http://vault.example.com', apiKey: 'k', project: 'p' }), /HTTPS/)
})

test('the in-memory vault keeps versions and labels', async () => {
  const vault = new MemoryVault()
  await vault.put('servers/a/x', 'one', 'first value', { labels: { server: 'a' } })
  await vault.put('servers/a/x', 'two', 'second value')
  assert.deepEqual(await vault.get('servers/a/x', 'read it'), { value: 'two', version: 2 })
  assert.deepEqual((await vault.list('servers')).map(item => item.path), ['servers/a/x'])
  vault.offline = true
  await assert.rejects(vault.get('servers/a/x', 'read it'), (error: any) => error.status === 503)
})

test('a conditional store sends the version it read and maps a conflict to 409', async () => {
  const { calls, vault } = fakeVault((operation, body) => {
    if (operation === 'secrets.ensure') return { body: { created: false, path: body.path } }
    if (operation === 'versions.add') return body.expectedLatest === 2 ? { body: { version: 3, etag: 'e' } } : { status: 409, body: { error: { code: 'version_conflict', message: 'changed' } } }
    return { status: 400, body: { error: { code: 'bad', message: 'unexpected' } } }
  })
  assert.deepEqual(await vault.put('servers/a/databases/b/password', 'secret', 'copy', { expectedLatest: 2 }), { version: 3 })
  assert.equal(calls[0].body.expectedLatest, undefined, 'the condition is not sent with secrets.ensure')
  assert.equal(calls[1].body.expectedLatest, 2)
  await assert.rejects(vault.put('servers/a/databases/b/password', 'secret', 'copy', { expectedLatest: 1 }), (error: any) => error.status === 409)

  const memory = new MemoryVault()
  await memory.put('servers/a/databases/b/password', 'one', 'seed', { expectedLatest: 0 })
  await assert.rejects(memory.put('servers/a/databases/b/password', 'two', 'copy', { expectedLatest: 0 }), (error: any) => error.status === 409)
})
