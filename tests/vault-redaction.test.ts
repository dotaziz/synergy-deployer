import assert from 'node:assert/strict'
import test from 'node:test'

import { runDeploymentCommand } from '../lib/deployment-command'

test('deployment command output hides vault values, also when a value is split across chunks', async () => {
  const secret = 'vault-value-7Hq2xP9z'
  let logged = ''
  // Prints the value in two writes, so it can arrive in two chunks.
  const script = `process.stdout.write(process.env.APP_SECRET.slice(0, 7)); setTimeout(() => { process.stdout.write(process.env.APP_SECRET.slice(7) + '\\n') }, 50)`
  const result = await runDeploymentCommand(`"${process.execPath}" -e "${script}"`, process.cwd(), { APP_SECRET: secret }, chunk => { logged += chunk }, () => {}, 0, [secret])
  assert.equal(result.code, 0)
  assert.ok(!logged.includes(secret) && !result.output.includes(secret), 'the value never reaches the log')
  assert.match(logged, /\[redacted\]/)
})

test('runtime logs hide the real value of a variable whose .env entry is a vault marker', async () => {
  const { mkdtemp, writeFile, rm } = await import('node:fs/promises')
  const { tmpdir } = await import('node:os')
  const path = await import('node:path')
  const { runtimeLogSecrets, redactRuntimeLog } = await import('../lib/runtime-log-reader')
  const root = await mkdtemp(path.join(tmpdir(), 'log-redaction-'))
  try {
    await writeFile(path.join(root, '.env'), 'SESSION_SECRET=vault:generate\n')
    const secret = 'Real-Session-Secret-9f2c1a'
    const secrets = await runtimeLogSecrets(root, { SESSION_SECRET: secret })
    const log = redactRuntimeLog(`boot with SESSION_SECRET=${secret}`, secrets)
    assert.ok(!log.includes(secret), 'the process value is redacted, not only the marker in .env')
  } finally {
    await rm(root, { recursive: true, force: true })
  }
})
