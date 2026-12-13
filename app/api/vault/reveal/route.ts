import { NextResponse } from 'next/server'
import { ApiError, jsonError } from '@/lib/api'
import { audit } from '@/lib/audit'
import { getSessionFromCookie } from '@/lib/auth'
import { requireRole } from '@/lib/rbac'
import { readBody, requireSameOrigin } from '@/lib/request-body'
import { requireVault } from '@/lib/vault'
import { vaultPath, vaultPurpose } from '@/lib/vault-policy'

export const dynamic = 'force-dynamic'

/**
 * Returns one secret value for "Fill from vault". Administrators only, matching the Manager's other
 * credential reveals (storage and remote storage), since vault paths include server administrator logins.
 * Every read is audited with its purpose.
 */
export async function POST(request: Request) {
  try {
    const user = await getSessionFromCookie()
    requireRole(user, ['admin'])
    requireSameOrigin(request)
    const body = await readBody(request, 4_000)
    let path: string, purpose: string
    try { path = vaultPath(body.path); purpose = vaultPurpose(body.purpose) } catch (error) { throw new ApiError(error instanceof Error ? error.message : 'Invalid request', 400) }
    const vault = requireVault()
    try {
      const secret = await vault.get(path, purpose)
      await audit(user?.id, 'vault.secret.read', `vault:${path}`, { version: secret.version, purpose })
      return NextResponse.json({ path, version: secret.version, value: secret.value }, { headers: { 'Cache-Control': 'no-store' } })
    } catch (error) {
      await audit(user?.id, 'vault.secret.read.denied', `vault:${path}`, { purpose, error: error instanceof Error ? error.message.slice(0, 200) : 'failed' })
      throw error
    }
  } catch (error) {
    return jsonError(error)
  }
}
