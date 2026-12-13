import { NextResponse } from 'next/server'
import { ApiError, jsonError } from '@/lib/api'
import { audit } from '@/lib/audit'
import { getSessionFromCookie } from '@/lib/auth'
import { requireRole } from '@/lib/rbac'
import { readBody, requireSameOrigin } from '@/lib/request-body'
import { requireVault } from '@/lib/vault'
import { VAULT_PREFIXES, vaultPath, vaultPurpose } from '@/lib/vault-policy'

export const dynamic = 'force-dynamic'

function valid<T>(read: () => T): T {
  try { return read() } catch (error) { throw new ApiError(error instanceof Error ? error.message : 'Invalid request', 400) }
}

/** Secret names and versions under a prefix, for the administrator-only "Fill from vault" picker. Values are never listed. */
export async function GET(request: Request) {
  try {
    requireRole(await getSessionFromCookie(), ['admin'])
    const prefix = new URL(request.url).searchParams.get('prefix') || ''
    const vault = requireVault()
    const prefixes = prefix ? [valid(() => vaultPath(`${prefix}/x`).slice(0, -2))] : [...VAULT_PREFIXES]
    const secrets = (await Promise.all(prefixes.map(item => vault.list(item)))).flat()
    return NextResponse.json({ secrets })
  } catch (error) {
    return jsonError(error)
  }
}

/** Saves a value as a new version. Used by SecretField after a form succeeds. */
export async function POST(request: Request) {
  try {
    const user = await getSessionFromCookie()
    requireRole(user, ['admin'])
    // A cookie-authenticated write: refuse requests from other sites, even same-site ones.
    requireSameOrigin(request)
    const body = await readBody(request, 64_000)
    const path = valid(() => vaultPath(body.path))
    const purpose = valid(() => vaultPurpose(body.purpose))
    if (typeof body.value !== 'string' || !body.value) throw new ApiError('value must be a non-empty string', 400)
    const { version } = await requireVault().put(path, body.value, purpose)
    await audit(user?.id, 'vault.secret.write', `vault:${path}`, { version, purpose })
    return NextResponse.json({ ok: true, path, version })
  } catch (error) {
    return jsonError(error)
  }
}
