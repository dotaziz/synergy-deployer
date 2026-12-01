import { NextResponse } from 'next/server'
import { jsonError } from '@/lib/api'
import { audit } from '@/lib/audit'
import { getSessionFromCookie } from '@/lib/auth'
import { requireRole } from '@/lib/rbac'
import { requireVault } from '@/lib/vault'
import { syncSecretsToVault } from '@/lib/vault-sync'

export const dynamic = 'force-dynamic'

/** Copies Manager-held credentials into the vault now. {"dryRun": true} lists what would be copied. */
export async function POST(request: Request) {
  try {
    const user = await getSessionFromCookie()
    requireRole(user, ['admin'])
    const body = await request.json().catch(() => ({}))
    const dryRun = body.dryRun !== false
    const reports = await syncSecretsToVault({ dryRun, vault: requireVault() })
    if (!dryRun) await audit(user?.id, 'vault.sync', 'vault', { copied: reports.reduce((total, report) => total + report.copied, 0), failed: reports.reduce((total, report) => total + report.failed.length, 0) })
    return NextResponse.json({ dryRun, reports })
  } catch (error) {
    return jsonError(error)
  }
}
