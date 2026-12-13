import assert from 'node:assert/strict'
import test from 'node:test'
import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { projectVaultEnv } from '../lib/project-vault-env'

test('an unreadable production env file stops vault filling instead of leaving markers as values', async t => {
  const temp = await realpath(os.tmpdir())
  const root = await mkdtemp(path.join(temp, 'manager-vault-env-test-'))
  t.after(async () => { assert.equal(path.dirname(root), temp); await rm(root, { recursive: true, force: true }) })
  await mkdir(path.join(root, '.env.production'))
  await writeFile(path.join(root, '.env'), 'PORT=3000\n')
  assert.deepEqual(await projectVaultEnv('app-id', root, 'next', 'console'), {}, 'without markers the unreadable file changes nothing')
  await writeFile(path.join(root, '.env'), 'SESSION_SECRET=vault:generate\n')
  await assert.rejects(projectVaultEnv('app-id', root, 'next', 'console'), (error: { status?: number; message: string }) => error.status === 409 && /\.env\.production could not be read/.test(error.message))
})
