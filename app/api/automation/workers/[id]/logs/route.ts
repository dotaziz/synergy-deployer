import { exec } from 'child_process'
import { promisify } from 'util'
import { NextResponse } from 'next/server'
import { getSessionFromCookie } from '@/lib/auth'
import { requireRole } from '@/lib/rbac'
import { ApiError, jsonError } from '@/lib/api'
import { query } from '@/lib/db'
import { runCommand } from '@/lib/exec'
import { ensureAutomationSchema } from '@/lib/automation-schema'
import { redactRuntimeLog, runtimeLogSecrets } from '@/lib/runtime-log-reader'
import { validatePm2Name, WorkerRecord } from '@/lib/workers'

const execAsync = promisify(exec)

export async function GET(_: Request, context: { params: Promise<{ id: string }> }) {
  try {
    const user = await getSessionFromCookie()
    requireRole(user, ['admin', 'operator', 'viewer'])
    await ensureAutomationSchema()
    const { rows } = await query<WorkerRecord>('select * from workers where id = $1', [(await context.params).id])
    if (!rows[0]) throw new ApiError('Worker not found', 404)
    validatePm2Name(rows[0].pm2_name)
    // Workers get the app's vault values in their environment, so hide those (and the .env values) as the
    // app log view does. If the values cannot be collected, show nothing rather than an unredacted log.
    const { stdout } = await execAsync('pm2 jlist', { windowsHide: true, encoding: 'utf8', maxBuffer: 32 * 1024 * 1024 })
    const list = JSON.parse(stdout) as Array<{ name: string; pm2_env?: { env?: Record<string, unknown> } }>
    const processEnv = list.find(item => item.name === rows[0].pm2_name)?.pm2_env?.env
    const secrets = await runtimeLogSecrets(rows[0].working_directory, processEnv)
    const result = await runCommand(`pm2 logs "${rows[0].pm2_name}" --lines 100 --nostream`, undefined, 15_000)
    return NextResponse.json({ output: redactRuntimeLog(result.output, secrets), exitCode: result.code })
  } catch (error) {
    return jsonError(error)
  }
}
