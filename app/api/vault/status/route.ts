import { NextResponse } from 'next/server'
import { jsonError } from '@/lib/api'
import { getSessionFromCookie } from '@/lib/auth'
import { requireRole } from '@/lib/rbac'
import { getVault } from '@/lib/vault'

export const dynamic = 'force-dynamic'

export async function GET() {
  try {
    const user = await getSessionFromCookie()
    requireRole(user, ['admin', 'operator', 'viewer'])
    const vault = getVault()
    if (!vault) return NextResponse.json({ enabled: false })
    // Only administrators may read values back (see ../reveal), so only they are offered "Fill from vault".
    return NextResponse.json({ enabled: true, backend: vault.backend, canReveal: user?.role === 'admin', ...(await vault.status()) })
  } catch (error) {
    return jsonError(error)
  }
}
