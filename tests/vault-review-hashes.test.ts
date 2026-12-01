import assert from 'node:assert/strict'
import test from 'node:test'

process.env.MANAGER_ENCRYPTION_KEY ||= 'test-only-manager-encryption-key'

import { encryptSecret, tagSecret, untagged, untaggedRow } from '../lib/secret-crypto'
import { SynergyVault } from '../lib/vault'

test('review hashes see the same credential before and after the vault sync tags it', () => {
  const ciphertext = encryptSecret('db-password')
  const tagged = tagSecret('servers/a-1/databases/b-2/password', 1, ciphertext)
  assert.equal(untagged(tagged), ciphertext)
  assert.equal(untagged(ciphertext), ciphertext)
  assert.equal(untagged(null), null)
  const row = { id: 'x', password_ciphertext: tagged, administrator_ciphertext: ciphertext, port: 5432 }
  assert.deepEqual(untaggedRow(row), { id: 'x', password_ciphertext: ciphertext, administrator_ciphertext: ciphertext, port: 5432 })
  assert.equal(JSON.stringify(untaggedRow(row)), JSON.stringify(untaggedRow({ ...row, password_ciphertext: ciphertext })))
})

test('the vault status check fails fast: no retries when the vault errors', async () => {
  let lists = 0
  const fetchImpl = (async (input: string | URL) => {
    if (String(input).endsWith('/api/health')) return new Response('{"ok":true}', { status: 200 })
    lists++
    return new Response(JSON.stringify({ error: { code: 'internal', message: 'down' } }), { status: 503, headers: { 'Content-Type': 'application/json' } })
  }) as typeof fetch
  const vault = new SynergyVault({ url: 'http://localhost:4100', apiKey: 'svk_test', project: 'synergy', fetch: fetchImpl })
  const status = await vault.status()
  assert.equal(status.ok, false)
  assert.equal(lists, 1, 'the status probe does not retry')
})
