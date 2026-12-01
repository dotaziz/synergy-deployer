import { ApiError } from './api'
import { query } from './db'
import { readProjectEnvironment } from './project-console'
import { resolveVaultEnvironment, vaultMarkers } from './vault-env'

/**
 * Values a project on this Manager takes from the vault (vault:generate, vault:provided, vault:deployer/...;
 * see vault-env.ts), by name, from its effective .env files. Deploys, restarts, the console and workers pass
 * them as environment variables, which apps read ahead of their .env files (Next.js, dotenv, Laravel), so
 * the secrets never touch the disk. Empty, without any vault call, when the files ask for nothing.
 */
export async function projectVaultEnv(projectId: string, rootPath: string, projectType: string | null | undefined, purpose: string): Promise<Record<string, string>> {
  // An unreadable .env file is not this lookup's to report: the app cannot read it either, and deploys
  // and restarts have always carried on without it.
  let fileEnv: Record<string, string>
  try { fileEnv = await readProjectEnvironment(rootPath, projectType ?? '') } catch { return {} }
  if (!Object.keys(vaultMarkers(fileEnv)).length) return {}
  const row = (await query<{ name: string; environment: string | null }>('select name, environment from projects where id=$1', [projectId])).rows[0]
  if (!row) throw new ApiError('Application not found', 404)
  const fill = await resolveVaultEnvironment({ id: projectId, name: row.name, environment_name: row.environment, project_type: projectType }, fileEnv, `${purpose} ${row.name}`)
  return fill?.values ?? {}
}
