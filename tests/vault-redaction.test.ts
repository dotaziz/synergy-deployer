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
