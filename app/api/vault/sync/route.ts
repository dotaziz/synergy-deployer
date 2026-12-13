import { NextResponse } from 'next/server'
import { ApiError, jsonError } from '@/lib/api'
import { audit } from '@/lib/audit'
import { getSessionFromCookie } from '@/lib/auth'
import { requireRole } from '@/lib/rbac'
import { readBody, requireSameOrigin } from '@/lib/request-body'
import { requireVault } from '@/lib/vault'
import { syncSecretsToVault } from '@/lib/vault-sync'

export const dynamic = 'force-dynamic'

/** Copies Manager-held credentials into the vault now. {"dryRun": true} lists what would be copied. */
export async function POST(request: Request) {
  try {
    const user = await getSessionFromCookie()
    requireRole(user, ['admin'])
    requireSameOrigin(request)
    // The body is optional ({"dryRun": true}); an oversized one is still refused.
    const body: { dryRun?: unknown } = await readBody(request, 4_000).catch(error => { if (error instanceof ApiError && error.status === 413) throw error; return {} })
    const dryRun = body.dryRun !== false
    const reports = await syncSecretsToVault({ dryRun, vault: requireVault() })
    if (!dryRun) await audit(user?.id, 'vault.sync', 'vault', { copied: reports.reduce((total, report) => total + report.copied, 0), failed: reports.reduce((total, report) => total + report.failed.length, 0) })
    return NextResponse.json({ dryRun, reports })
  } catch (error) {
    return jsonError(error)
  }
}
