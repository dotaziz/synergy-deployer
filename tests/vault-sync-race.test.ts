import assert from 'node:assert/strict'
import test from 'node:test'

// Needs a disposable PostgreSQL database: MANAGER_VAULT_SYNC_TEST_DATABASE_URL=postgresql://…/manager_vault_sync_test
const url = process.env.MANAGER_VAULT_SYNC_TEST_DATABASE_URL

test('overlapping vault syncs never leave an older password as the latest vault version', { skip: !url }, async () => {
  process.env.DATABASE_URL = url
  process.env.MANAGER_ENCRYPTION_KEY ||= 'test-only-manager-encryption-key'
  const { query, db } = await import('../lib/db')
  const { encryptSecret, vaultTag } = await import('../lib/secret-crypto')
  const { syncSecretsToVault, SOURCES } = await import('../lib/vault-sync')
  const { MemoryVault } = await import('../lib/vault')
  try {
    await query(`create table if not exists managed_servers(id uuid primary key default gen_random_uuid(), name text not null)`)
    await query(`create table if not exists remote_storage_connections(id uuid primary key default gen_random_uuid(), server_id uuid not null references managed_servers(id), name text not null, provider text not null, host text not null, username text, password_ciphertext text)`)
    await query(`create table if not exists remote_storage_services(id uuid primary key default gen_random_uuid(), server_id uuid not null references managed_servers(id), connection_id uuid not null references remote_storage_connections(id), name text not null, database_name text not null, username text, password_ciphertext text)`)
    const memory = new MemoryVault()
    let slowNext = true
    const vault = Object.assign(Object.create(memory), {
      async put(path: string, value: string, purpose: string, options?: { labels?: Record<string, string> }) {
        // The first run publishes the old password slowly while the Manager changes it.
        if (slowNext) { slowNext = false; await new Promise(resolve => setTimeout(resolve, 500)) }
        return memory.put(path, value, purpose, options)
      },
    })
    const server = (await query(`insert into managed_servers(name) values('Race Server') returning id`)).rows[0].id
    const connection = (await query(`insert into remote_storage_connections(server_id,name,provider,host) values($1,'race','postgresql','10.0.0.9') returning id`, [server])).rows[0].id
    const service = (await query(`insert into remote_storage_services(server_id,connection_id,name,database_name,username,password_ciphertext) values($1,$2,'race','race_db','race',$3) returning id`, [server, connection, encryptSecret('old-password-1234')])).rows[0].id

    const first = syncSecretsToVault({ vault, sources: [SOURCES[0]], serverId: server })
    await new Promise(resolve => setTimeout(resolve, 100))
    await query('update remote_storage_services set password_ciphertext=$1 where id=$2', [encryptSecret('new-password-5678'), service])
    const second = syncSecretsToVault({ vault, sources: [SOURCES[0]], serverId: server })
    await Promise.all([first, second])

    const tag = vaultTag((await query('select password_ciphertext from remote_storage_services where id=$1', [service])).rows[0].password_ciphertext)
    assert.ok(tag, 'the Manager row is tagged')
    const history = memory.versions.get(tag.path) ?? []
    assert.equal(history.at(-1), 'new-password-5678', 'the vault latest is the new password')
    assert.equal(tag.version, history.length, 'the tag points at the latest version')

    // Someone adds a value in the vault, then the Manager changes the password: the vault value is kept.
    await memory.put(tag.path, 'set-in-the-vault-9999', 'staff edit')
    await query('update remote_storage_services set password_ciphertext=$1 where id=$2', [encryptSecret('manager-change-4321'), service])
    const [conflict] = await syncSecretsToVault({ vault: memory, sources: [SOURCES[0]], serverId: server })
    assert.equal(conflict.failed.length, 1)
    assert.match(conflict.failed[0].error, /newer value at .*\(version 3\)/)
    assert.equal(memory.versions.get(tag.path)!.at(-1), 'set-in-the-vault-9999', 'the vault value was not overwritten')
    assert.equal(vaultTag((await query('select password_ciphertext from remote_storage_services where id=$1', [service])).rows[0].password_ciphertext), null, 'the Manager row stays untagged until resolved')

    // The vault already holding the Manager's value (an interrupted run) is adopted, not duplicated.
    await memory.put(tag.path, 'manager-change-4321', 'copied by a run that stopped before tagging')
    const [adopted] = await syncSecretsToVault({ vault: memory, sources: [SOURCES[0]], serverId: server })
    assert.equal(adopted.copied, 1)
    assert.equal(memory.versions.get(tag.path)!.length, 4, 'no duplicate version')
    assert.equal(vaultTag((await query('select password_ciphertext from remote_storage_services where id=$1', [service])).rows[0].password_ciphertext)?.version, 4)

    // From then on Manager changes are copied as before.
    await query('update remote_storage_services set password_ciphertext=$1 where id=$2', [encryptSecret('next-manager-change-1'), service])
    const [next] = await syncSecretsToVault({ vault: memory, sources: [SOURCES[0]], serverId: server })
    assert.equal(next.copied, 1)
    assert.equal(memory.versions.get(tag.path)!.at(-1), 'next-manager-change-1')
  } finally {
    await db.end()
  }
})
