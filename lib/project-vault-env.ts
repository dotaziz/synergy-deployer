import { ApiError } from './api'
import { query } from './db'
import { readProjectEnvironmentFiles } from './project-console'
import { resolveVaultEnvironment, vaultMarkers } from './vault-env'

/**
 * Values a project on this Manager takes from the vault (vault:generate, vault:provided, vault:deployer/...;
 * see vault-env.ts), by name, from its effective .env files. Deploys, restarts, the console and workers pass
 * them as environment variables, which apps read ahead of their .env files (Next.js, dotenv, Laravel), so
 * the app's .env files keep only markers (PM2's saved process list and the rollback snapshot of a release
 * do hold the values, readable only by the Manager's own account). Empty, without any vault call, when the files ask for nothing.
 */
export async function projectVaultEnv(projectId: string, rootPath: string, projectType: string | null | undefined, purpose: string): Promise<Record<string, string>> {
  // Production files too: deploys, restarts and workers run the app in production, where frameworks load
  // .env.production(.local), so a marker there would otherwise reach the app as its literal text.
  const { env: fileEnv, unreadable } = await readProjectEnvironmentFiles(rootPath, projectType ?? '', 'production')
  if (!Object.keys(vaultMarkers(fileEnv)).length) return {}
  // Without markers an unreadable file changes nothing here, and deploys have always carried on past one.
  // With markers it might override or add one, so resolving the rest would be a guess: refuse instead of
  // letting the app start with a marker's text as its secret.
  if (unreadable.length) {
    throw new ApiError(`${unreadable.map(item => item.file).join(', ')} could not be read, so the application's vault values cannot be filled in reliably. Fix or remove ${unreadable.length > 1 ? 'those files' : 'that file'}.`, 409)
  }
  const row = (await query<{ name: string; environment: string | null }>('select name, environment from projects where id=$1', [projectId])).rows[0]
  if (!row) throw new ApiError('Application not found', 404)
  const fill = await resolveVaultEnvironment({ id: projectId, name: row.name, environment_name: row.environment, project_type: projectType }, fileEnv, `${purpose} ${row.name}`)
  return fill?.values ?? {}
}
