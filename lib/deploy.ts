import { query } from '@/lib/db'
import { resolveVaultEnvironment } from '@/lib/vault-env'
import { runCommand } from '@/lib/exec'
import { prepareGitAccess, gitEnvironment, gitCommand } from '@/lib/git-access'
import { existsSync, readFileSync } from 'fs'
import net from 'net'
import { rm, writeFile } from 'fs/promises'
import path from 'path'
import { DeploymentRelease, sourceFingerprint } from '@/lib/deployment-release'
import { withBuildSlot, withInstallationSlot } from '@/lib/deployment-capacity'
import { withHeapLimit } from '@/lib/server-memory-policy'
import { directStartCommand, planDirectStart, type DirectStart, type DirectStartPlan } from '@/lib/direct-start'
import { acquireProjectOperation } from '@/lib/project-operation'
import { discardSeededCaches, seedBuildCache } from '@/lib/deployment-build-cache'
import { classifyLocalChanges, inspectLocalChanges, localChangesMessage, recordBuildChanges, restoreGeneratedFiles, type BuildChanges } from '@/lib/deployment-build-changes'
import { installWithDependencyCache, assertAuditPassed, formatAuditFindings, loadAuditExceptions } from '@/lib/deployment-cache'
import { ensureDeploymentSchema } from '@/lib/deployment-schema'
import { cleanReason } from '@/lib/security-gate-policy'
import { beginReleaseActivation } from '@/lib/deployment-activation'
import { captureProjectProcesses, stopProjectProcesses } from '@/lib/deployment-processes'
import { recoverProjectTerminalLocks } from '@/lib/deployment-terminals'
import { logProjectDirectoryHandles } from '@/lib/deployment-locks'
import { managedStartCommand, managedRuntimeEnvironment } from '@/lib/deployment-runtime'
import { formatRuntimeDiagnostics } from '@/lib/deployment-diagnostics'
import { parse as parseDotenv } from 'dotenv'
import { getProjectTypeDefaults, getProjectPortEnvironment, normalizeProjectType, type ProjectType } from '@/lib/project-types'
import { notifyDeploy, sendNotification } from '@/lib/notify'
import { getProjectDatabaseEnv } from '@/lib/project-databases'
import { getProjectDataServiceEnv } from '@/lib/data-services'
import { projectRuntimeEnvironment } from '@/lib/runtimes'
import { waitForDeploymentHealth } from '@/lib/deployment-health'
import { applicationHealthProfile } from '@/lib/health-profiles'
import { createDeploymentLogWriter } from '@/lib/deployment-log'
import { customStartupWarning } from '@/lib/startup-diagnostics'
import { runDeploymentCommand } from '@/lib/deployment-command'
import { detectGoBuildCommand } from '@/lib/deployment-go'
import { syncDeploymentCheckout } from '@/lib/deployment-git'
import { defaultInstallCommand, detectCheckoutProjectType, prepareProjectCheckout, prepareProjectParent, resolveCheckoutCommands, runPreparedDeploymentCommand, localNpmInstall } from '@/lib/deployment-preparation'
import { allocateTemporaryPort } from '@/lib/ports'
import { updateCaddyDomainsStrict } from '@/lib/caddy'

/**
 * Read the target project's own .env / .env.local directly and pass the
 * values explicitly to install/pre-deploy/build child processes, instead of
 * relying on the nested `next build` (or migration) process to load them
 * itself. Deploys run in-process inside the manager's own long-lived Next.js
 * server, and builds spawned that way have intermittently failed to see
 * vars like DATABASE_URL that a manually-run build in the same directory
 * picks up fine — root cause not pinned down, so this sidesteps it rather
 * than depending on env-file auto-loading working inside a nested spawn.
 * For frontend/Node projects, .env.local wins over .env for shared keys,
 * matching Next's precedence. Laravel intentionally reads only .env so an
 * unrelated .env.local file cannot override its production configuration.
 */
function loadProjectEnvFile(rootPath: string, projectType?: ProjectType | null): Record<string, string> {
  const merged: Record<string, string> = {}
  const filenames = normalizeProjectType(projectType) === 'laravel' ? ['.env'] : ['.env', '.env.local']
  for (const filename of filenames) {
    const filePath = path.join(rootPath, filename)
    if (!existsSync(filePath)) continue
    try {
      Object.assign(merged, parseDotenv(readFileSync(filePath)))
    } catch {
      // Ignore unreadable/malformed env files — build will surface its own error if a var is missing
    }
  }
  return merged
}

/**
 * Values the project's .env files ask the vault for (vault:generate, vault:provided, vault:<path>; see
 * vault-env.ts), by name. They reach builds and PM2 as environment variables, which apps read ahead of
 * their .env files (Next.js, dotenv, Laravel), so the secrets never touch the disk. Empty, without any
 * vault call, when the files ask for nothing.
 */
export async function projectVaultEnv(projectId: string, rootPath: string, projectType: ProjectType | null | undefined, purpose: string): Promise<Record<string, string>> {
  const fileEnv = loadProjectEnvFile(rootPath, projectType)
  if (!Object.values(fileEnv).some(value => value.startsWith('vault:'))) return {}
  const row = (await query<{ name: string; environment: string | null }>('select name, environment from projects where id=$1', [projectId])).rows[0]
  if (!row) throw new Error('Application not found')
  const fill = await resolveVaultEnvironment({ id: projectId, name: row.name, environment_name: row.environment, project_type: projectType }, fileEnv, undefined, `${purpose} ${row.name}`)
  return fill?.values ?? {}
}

export interface DeployProject {
  id: string
  /** Memory limit in MB; Node apps get a matching heap cap. Loaded by the engine itself. */
  memory_limit_mb?: number | null
  /** 'direct' once the app has been switched to start without the runner. Loaded by the engine itself. */
  start_method?: string | null
  name: string
  repo_url: string
  default_branch: string
  root_path: string
  install_cmd: string | null
  build_cmd: string | null
  deploy_script?: string | null
  start_cmd: string | null
  pre_deploy_cmd?: string | null
  post_deploy_cmd?: string | null
  project_type?: ProjectType | null
  pm2_name: string
  port: number | null
  github_connection_id?: string | null
  runtime_versions?: Record<string, string> | null
}

export interface DeployOptions {
  /** Operator accepts activation without HTTP readiness checks for this release. */
  healthCheck?: boolean
  /** Skip the temporary-port boot check for this deployment; final health and rollback remain enabled. */
  preflight?: boolean
  userId?: string | null
  trigger: 'manual' | 'webhook' | 'promote' | 'rollback'
  commitSha?: string
  /** When promoting, the staging branch to merge into the production branch */
  mergeBranch?: string
  /** When promoting, the exact commit staging is running. Merged instead of the newest commit on mergeBranch. */
  mergeCommit?: string
  /** An administrator chose to deploy this one release even if the dependency security gate would block it. */
  acceptSecurityRisk?: { reason: string }
}

export interface DeployResult {
  deploymentId: string
  status: 'success' | 'failed' | 'skipped'
  log: string
  commitSha?: string | null
}

const GIT_NETWORK_TIMEOUT = 300_000 // 5 minutes

// Cancellation flags shared across route bundles (deployments run in-process)
const cancelledDeployments: Set<string> =
  ((globalThis as unknown as { __cancelledDeployments?: Set<string> }).__cancelledDeployments ??= new Set())
const activeDeployments: Set<string> =
  ((globalThis as unknown as { __activeDeployments?: Set<string> }).__activeDeployments ??= new Set())

/** Installation, build and script commands stop their process tree when cancelled. */
export function requestDeployCancel(deploymentId: string) {
  cancelledDeployments.add(deploymentId)
}

function throwIfCancelled(deploymentId: string) {
  if (cancelledDeployments.has(deploymentId)) {
    throw new Error('Deployment cancelled by user')
  }
}
const MANAGER_ROOT = process.cwd()
const PM2_RUNNER = path.join(MANAGER_ROOT, 'scripts', 'pm2-runner.js')
const STATIC_SERVER = path.join(MANAGER_ROOT, 'scripts', 'static-server.js')
const CONTROL_PLANE_ENV_KEYS = [
  'JWT_SECRET',
  'MANAGER_ENCRYPTION_KEY',
  'GITHUB_CLIENT_ID',
  'GITHUB_CLIENT_SECRET',
  'DATABASE_HOST',
  'DATABASE_PORT',
  'DATABASE_NAME',
  'DATABASE_USER',
  'DATABASE_PASSWORD',
]

async function getInstallCommand(project: DeployProject) {
  return project.install_cmd ?? await defaultInstallCommand(project.root_path, project.project_type)
}

async function prepareDeploymentProject(project: DeployProject, append: (chunk: string) => void | Promise<void>) {
  const detected = await detectCheckoutProjectType(project.root_path)
  const commands = resolveCheckoutCommands(project, detected)
  await prepareProjectCheckout(project.root_path, commands.project_type, append)
  if (commands !== project) {
    // Do not overwrite command settings edited while checkout was running.
    const updated = await query(
      `UPDATE projects SET project_type = $1, install_cmd = $2, build_cmd = $3, start_cmd = $4
       WHERE id = $5 AND project_type IS NOT DISTINCT FROM $6
       AND install_cmd IS NOT DISTINCT FROM $7 AND build_cmd IS NOT DISTINCT FROM $8
       AND start_cmd IS NOT DISTINCT FROM $9 RETURNING id`,
      [commands.project_type, commands.install_cmd, commands.build_cmd, commands.start_cmd, project.id,
        project.project_type ?? null, project.install_cmd, project.build_cmd, project.start_cmd]
    )
    if (!updated.rowCount) throw new Error('Project settings changed during checkout; retry deployment with the current settings')
    Object.assign(project, commands)
    await append(`[prepare] Detected ${detected}; corrected the default Next.js registration. Deployment script and assigned port are unchanged\n`)
  }
}

async function getBuildCommand(project: DeployProject, execute: (command: string) => Promise<{ code: number; output: string }>, append: (chunk: string) => void | Promise<void>) {
  if (!project.build_cmd && normalizeProjectType(project.project_type) === 'go') {
    return detectGoBuildCommand(project.root_path, execute, append)
  }
  return project.build_cmd ?? getProjectTypeDefaults(project.project_type).buildCmd
}

async function executeDeploymentScript(
  script: string,
  branch: string,
  execute: (command: string) => Promise<{ code: number; output: string }>,
  append: (chunk: string) => void | Promise<void>
) {
  const lines = script.replace(/\r\n/g, '\n').split('\n')

  for (let index = 0; index < lines.length; index++) {
    const source = lines[index].trim()
    if (!source || source.startsWith('#')) continue

    // Manager runs on Windows, where cmd.exe expands %BRANCH% instead of $BRANCH.
    const command = process.platform === 'win32'
      ? source.replace(/\$\{BRANCH\}|\$BRANCH\b/g, '%BRANCH%')
      : source

    await append(`[script:${index + 1}] ${source}\n`)
    const result = await execute(command)
    if (result.code !== 0) {
      throw new Error(`Deployment script failed at line ${index + 1}`)
    }
  }
}

function getStartCommand(project: DeployProject) {
  return project.start_cmd ?? getProjectTypeDefaults(project.project_type).startCmd
}

/** Whether this app can start without the runner, judged from its files in `rootPath`. */
export function directStartPlan(project: DeployProject, rootPath: string): DirectStartPlan {
  let scripts: Record<string, string> | null = null
  try { scripts = JSON.parse(readFileSync(path.join(rootPath, 'package.json'), 'utf8')).scripts || {} } catch { scripts = null }
  return planDirectStart({
    startCmd: getStartCommand(project), projectType: normalizeProjectType(project.project_type), port: project.port,
    nodePinned: !!project.runtime_versions?.node, root: rootPath, scripts,
    exists: file => existsSync(file), join: (...parts) => path.join(...parts),
    read: file => { try { return readFileSync(file, 'utf8') } catch { return null } },
  })
}

/** The direct start to use, only for an app that has been switched and still qualifies. */
function activeDirectStart(project: DeployProject, rootPath: string): DirectStart | null {
  return project.start_method === 'direct' ? directStartPlan(project, rootPath).direct : null
}

function getPm2StartCommand(project: DeployProject, rootPath: string) {
  const projectType = normalizeProjectType(project.project_type)
  const portArg = project.port ? ` -p ${project.port}` : ''

  if (projectType === 'next' && !project.start_cmd && !project.runtime_versions?.node) {
    const nextBin = path.join(rootPath, 'node_modules', 'next', 'dist', 'bin', 'next')
    return `pm2 start "${nextBin}" --interpreter node --name "${project.pm2_name}" -- start${portArg}`
  }

  if (projectType === 'angular' && !project.start_cmd) {
    return `pm2 start "${STATIC_SERVER}" --interpreter node --name "${project.pm2_name}"`
  }

  const startCmd = getStartCommand(project)
  if (!startCmd) {
    throw new Error(`No start command configured for ${project.pm2_name}`)
  }

  const direct = activeDirectStart(project, rootPath)
  if (direct) return directStartCommand(direct, project.pm2_name)

  return `pm2 start "${PM2_RUNNER}" --interpreter node --name "${project.pm2_name}" --shutdown-with-message --kill-timeout 15000`
}

function getRuntimeEnv(project: DeployProject, rootPath: string, databaseEnv: Record<string, string> = {}): Record<string, string> {
  const startCmd = getStartCommand(project)
  const projectEnv = loadProjectEnvFile(rootPath, project.project_type)
  // A direct start applies the variables its start command set itself (cross-env, node flags).
  const directEnv = activeDirectStart(project, rootPath)?.env ?? {}
  const nodeOptions = [projectEnv.NODE_OPTIONS, directEnv.NODE_OPTIONS].filter(Boolean).join(' ')
  return {
    ...Object.fromEntries(CONTROL_PLANE_ENV_KEYS.map((key) => [key, ''])),
    ...projectEnv,
    ...directEnv,
    // A memory limit caps Node's heap, so a leak restarts this app instead of starving the server.
    ...(project.memory_limit_mb ? { NODE_OPTIONS: withHeapLimit(nodeOptions, project.memory_limit_mb) } : nodeOptions ? { NODE_OPTIONS: nodeOptions } : {}),
    ...databaseEnv,
    ...projectRuntimeEnvironment(project.runtime_versions),
    HOSTNAME: normalizeProjectType(project.project_type) === 'angular' ? '127.0.0.1' : '0.0.0.0',
    MANAGER_APP_CWD: rootPath,
    MANAGER_PORT: project.port ? project.port.toString() : '',
    ...(startCmd ? { MANAGER_START_CMD: managedStartCommand(startCmd, normalizeProjectType(project.project_type), project.port) } : {}),
    ...managedRuntimeEnvironment(normalizeProjectType(project.project_type)),
    ...getProjectPortEnvironment(project.project_type, project.port),
  }
}

async function cleanGitLock(rootPath: string, append: (chunk: string) => void) {
  const lockFile = path.join(rootPath, '.git', 'index.lock')
  if (existsSync(lockFile)) {
    try {
      await rm(lockFile, { force: true })
      append(`[git] Removed stale index.lock file\n`)
    } catch (e) {
      append(`[git] Failed to remove index.lock: ${e instanceof Error ? e.message : String(e)}\n`)
    }
  }
}

async function runGitCommandWithRetry(
  run: (cmd: string, cwd?: string, timeout?: number) => Promise<{ code: number, output: string }>,
  cmd: string,
  rootPath: string,
  append: (chunk: string) => void,
  retries = 2
): Promise<{ code: number, output: string }> {
  for (let i = 0; i <= retries; i++) {
    const res = await run(cmd, rootPath, GIT_NETWORK_TIMEOUT)
    if (res.code === 0) return res

    // Don't retry auth errors
    if (res.output.includes('Authentication failed') || res.output.includes('Cannot prompt')) {
      return res
    }

    if (i < retries) {
      append(`[retry] Command failed, retrying in 2s...\n`)
      await new Promise(r => setTimeout(r, 2000))
      // Clean lock before retry just in case
      await cleanGitLock(rootPath, append)
    }
  }
  return { code: 1, output: 'Max retries reached' } // Should return last result ideally, but this loop structure returns last result if code != 0
}

/** Check if a deploy is already running for this project */
async function isDeployRunning(projectId: string): Promise<boolean> {
  const TIMEOUT_MINUTES = 30

  // Find all running deployments for this project
  const { rows } = await query<{ id: string; started_at: string }>(
    `SELECT id, started_at FROM deployments WHERE project_id = $1 AND status = 'running'`,
    [projectId]
  )

  if (rows.length === 0) return false

  // Check if any running deployments are stale (older than TIMEOUT_MINUTES)
  const now = new Date()
  const staleDeployments = rows.filter(row => {
    if (activeDeployments.has(row.id)) return false
    if (!row.started_at) return false
    const startedAt = new Date(row.started_at)
    const elapsedMinutes = (now.getTime() - startedAt.getTime()) / (1000 * 60)
    return elapsedMinutes > TIMEOUT_MINUTES
  })

  // Auto-fail stale deployments
  for (const stale of staleDeployments) {
    const startedAt = new Date(stale.started_at)
    const elapsedMinutes = Math.floor((now.getTime() - startedAt.getTime()) / (1000 * 60))
    const log = `[timeout] Deployment exceeded ${TIMEOUT_MINUTES} minute timeout (ran for ${elapsedMinutes} minutes). Auto-failed to allow new deployments.`

    await query(
      `UPDATE deployments SET status = 'failed', finished_at = now(), log = COALESCE(log || $1, $1) WHERE id = $2`,
      ['\n' + log, stale.id]
    )
  }

  // Return true only if there are still active (non-stale) deployments
  return rows.length > staleDeployments.length
}

async function getPm2ProcessStatus(name: string, timeoutMs: number): Promise<string | undefined> {
  // Never stream jlist output: it includes every managed application's environment.
  const result = await runCommand('pm2 jlist', undefined, timeoutMs)
  if (result.code !== 0) return undefined
  try {
    const processes = JSON.parse(result.output) as Array<{ name: string; pm2_env?: { status?: string } }>
    const process = processes.find(item => item.name === name)
    return process ? process.pm2_env?.status : 'missing'
  } catch {
    return undefined
  }
}


/**
 * Restarts a running app with its environment rebuilt from its env files, exactly as a
 * deployment would start it, then waits until it answers again. PM2 keeps the
 * environment an app was started with, so a plain restart would ignore .env changes.
 */
export async function restartWithFreshEnvironment(projectId: string, onProgress?: (message: string) => void | Promise<void>) {
  const { rows } = await query<DeployProject>(
    `select id, name, repo_url, default_branch, project_type, root_path, install_cmd, build_cmd, deploy_script, start_cmd, pre_deploy_cmd, post_deploy_cmd,
            runtime_versions, pm2_name, port, github_connection_id from projects where id=$1`, [projectId])
  const project = rows[0]
  if (!project) throw new Error('Application not found')
  if (!/^[A-Za-z0-9._-]+$/.test(project.pm2_name)) throw new Error('Invalid PM2 application name')
  Object.assign(project, await appStartSettings(project.id))
  const databaseEnv = { ...await projectVaultEnv(project.id, project.root_path, project.project_type, 'restart'), ...await getProjectDatabaseEnv(project.id), ...await getProjectDataServiceEnv(project.id) }
  const env = getRuntimeEnv(project, project.root_path, databaseEnv)
  if (normalizeProjectType(project.project_type) === 'laravel') {
    // Laravel caches configuration, including database credentials.
    await rm(path.join(project.root_path, 'bootstrap', 'cache', 'config.php'), { force: true }).catch(() => undefined)
  }
  const restart = await runCommand(`pm2 restart "${project.pm2_name}" --update-env`, project.root_path, 60_000, undefined, env, false)
  if (restart.code !== 0) return { healthy: false, reason: 'PM2 could not restart the application' }
  if (project.port) {
    const health = await waitForDeploymentHealth(project.port, { ...await applicationHealthProfile(project.pm2_name), checkProcess: timeout => getPm2ProcessStatus(project.pm2_name, timeout), onProgress })
    return { healthy: health.healthy, reason: health.healthy ? null : health.reason || 'Health check failed' }
  }
  await new Promise(resolve => setTimeout(resolve, 5000))
  const status = await getPm2ProcessStatus(project.pm2_name, 15_000)
  return { healthy: status === 'online', reason: status === 'online' ? null : `Process is ${status || 'unknown'}` }
}

async function createDeployment(project: DeployProject, options: DeployOptions) {
  await ensureDeploymentSchema()
  if (await isDeployRunning(project.id)) return null
  const { assertProjectSetupComplete } = await import('@/lib/project-setup')
  await assertProjectSetupComplete(project.id)
  const { acquireProjectOperation } = await import('@/lib/project-operation')
  const release = await acquireProjectOperation(project.id)
  try {
    const { rows } = await query<{ id: string }>(
      "INSERT INTO deployments (project_id,user_id,status,trigger,started_at,phase,branch) VALUES ($1,$2,'running',$3,now(),'prepare',$4) RETURNING id",
      [project.id, options.userId || null, options.trigger, project.default_branch || 'main'])
    return rows[0].id
  } finally { await release() }
}

export async function runDeploy(project: DeployProject, options: DeployOptions): Promise<DeployResult> {
  const id = await createDeployment(project, options)
  return id ? runDeployAsync(project, options, id) : { deploymentId: '', status: 'skipped', log: 'Deploy already running for this project' }
}

export async function startDeploy(project: DeployProject, options: DeployOptions): Promise<string | null> {
  const id = await createDeployment(project, options)
  if (id) void runDeployAsync(project, options, id).catch(error => console.error('[Manager] Deployment finalization failed:', error))
  return id
}

/** The app's memory limit and start method, or defaults if they are not set or cannot be read. */
async function appStartSettings(projectId: string): Promise<{ memory_limit_mb: number | null; start_method: string | null }> {
  try {
    const { rows } = await query<{ memory_limit_mb: number | null; start_method: string | null }>('select memory_limit_mb, start_method from projects where id=$1', [projectId])
    return { memory_limit_mb: rows[0]?.memory_limit_mb ?? null, start_method: rows[0]?.start_method ?? null }
  } catch { return { memory_limit_mb: null, start_method: null } }
}

async function runDeployAsync(project: DeployProject, options: DeployOptions, deploymentId: string): Promise<DeployResult> {
  project = { ...project, ...await appStartSettings(project.id) }
  activeDeployments.add(deploymentId)
  const started = Date.now()
  let log = '[system] Starting isolated deployment; current release stays online during build\n'
  let activating = false
  let accepted = false
  let recoverable = true
  let previousStatus: string | undefined
  let previousProcessFile: string | undefined
  const pausedWorkers: string[] = []
  let previewName: string | undefined
  let previewRunning = false
  let previewPort: number | undefined
  let caddyOnPreview = false
  let projectDomains: string[] = []
  const release = new DeploymentRelease(project.root_path, project.id, deploymentId)
  const branch = project.default_branch || 'main'
  const root = release.candidate
  const check = () => throwIfCancelled(deploymentId)
  const redact = (value: string) => value.replace(/(https?:\/\/)[^\s/@]+@/gi, '$1[REDACTED]@')
  const logWriter = createDeploymentLogWriter(chunk => query("UPDATE deployments SET log=COALESCE(log,'') || $1 WHERE id=$2", [chunk, deploymentId]))
  logWriter.append(log)
  const flush = () => logWriter.flush()
  const append = async (chunk: string) => { const safe = redact(chunk); log += safe; logWriter.append(safe) }
  let lastStage = { phase: 'prepare', startedAt: Date.now() }
  const stage = async (phase: string) => {
    check()
    await append(`[timing] ${lastStage.phase}: ${Math.round((Date.now() - lastStage.startedAt) / 1000)}s\n`)
    lastStage = { phase, startedAt: Date.now() }
    await query('UPDATE deployments SET phase=$1 WHERE id=$2', [phase, deploymentId])
    await append('[stage] ' + phase + '\n')
  }
  let access: Awaited<ReturnType<typeof prepareGitAccess>> | undefined
  const git = async (command: string, cwd = root) => {
    check()
    // Trust only the explicitly configured checkout for this one Git invocation.
    // This avoids per-account global settings when Windows restores PM2 as SYSTEM.
    const invocation = gitCommand(command, project.root_path)
    const network = ['clone', 'fetch', 'pull', 'push', 'ls-remote'].includes(invocation.args[0])
    const gitEnv = gitEnvironment(network ? access?.config || [] : [], cwd)
    const result = await runCommand(invocation, cwd, GIT_NETWORK_TIMEOUT, undefined, gitEnv, false, { redact: access?.secrets || [] })
    check()
    return result
  }
  const loggedGit = async (command: string, cwd = root) => {
    const result = await git(command, cwd)
    await append(result.output)
    if (result.code !== 0) throw new Error('Git command failed; candidate retained and current source unchanged')
    return result
  }
  const pm2 = async (command: string, cwd = project.root_path, env?: Record<string, string>) => {
    const result = await runCommand(command, cwd, 60_000, undefined, env, false)
    await append(result.output)
    if (result.code) throw new Error('PM2 operation failed')
    return result
  }
  const runtimeFailure = async (name: string, env: Record<string, string>, reason: string) => {
    try {
      const logs = await runCommand(`pm2 logs "${name}" --err --nostream --lines 20`, root, 15_000, undefined, undefined, false)
      const diagnostic = formatRuntimeDiagnostics(logs.output.slice(-16_000), env)
      if (diagnostic.details) await append(diagnostic.details)
      return reason + (diagnostic.summary ? '; runtime cause: ' + diagnostic.summary : '; inspect the application runtime logs for details')
    } catch { return reason + '; runtime logs could not be collected' }
  }
  const stopService = async (name: string, action: 'stop' | 'delete', laravel = false, serviceRoot = project.root_path) => {
    const snapshot = await runCommand('pm2 jlist', undefined, 15_000)
    if (snapshot.code) throw new Error('Cannot inspect project processes before stopping the service')
    const services = (JSON.parse(snapshot.output) as Array<{ name: string; pid: number; pm2_env: { pm_cwd: string } }>).filter(item => item.name === name)
    for (const service of services) {
      if (!service.pm2_env.pm_cwd || path.resolve(service.pm2_env.pm_cwd).toLowerCase() !== path.resolve(serviceRoot).toLowerCase()) {
        throw new Error('PM2 service directory does not match the application; refusing to stop it')
      }
    }
    const processes = await captureProjectProcesses(serviceRoot, services.map(item => item.pid).filter(pid => pid > 0), laravel)
    // Run outside the application directory so the stop command cannot hold a directory being renamed.
    if (services.length) await pm2(`pm2 ${action} "${name}"`, path.dirname(serviceRoot))
    await stopProjectProcesses(processes, append)
  }
  try {
    await flush()
    if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(branch) || branch.includes('..')) throw new Error('Invalid deployment branch')
    if (options.commitSha && !/^[a-fA-F0-9]{7,40}$/.test(options.commitSha)) throw new Error('Invalid deployment commit')
    if (options.mergeBranch && (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(options.mergeBranch) || options.mergeBranch.includes('..'))) throw new Error('Invalid promotion branch')
    if (options.mergeCommit && !/^[a-fA-F0-9]{7,40}$/.test(options.mergeCommit)) throw new Error('Invalid promotion commit')
    if (!/^[A-Za-z0-9._-]+$/.test(project.pm2_name)) throw new Error('Invalid PM2 application name')
    if (path.resolve(project.root_path).toLowerCase() === path.resolve(MANAGER_ROOT).toLowerCase()) {
      throw new Error('Manager must be upgraded with its verified release installer, not its own application deployer')
    }
    const commands = [project.deploy_script, project.install_cmd, project.build_cmd, project.pre_deploy_cmd, project.post_deploy_cmd].filter(Boolean).join('\n')
    if (commands.toLowerCase().replace(/\\/g, '/').includes(project.root_path.toLowerCase().replace(/\\/g, '/'))) {
      throw new Error('Deployment commands reference the live directory. Use candidate-relative commands for isolated deployment')
    }
    if (/(?:^|[\n;&|])\s*(?:pm2|caddy|taskkill|net\s+stop|sc\s+stop)\b/i.test(commands)) {
      throw new Error('Deployment scripts cannot control live services; Manager activates the candidate after verification')
    }
    access = await prepareGitAccess(project)
    const repoUrl = project.repo_url
    await prepareProjectParent(project.root_path)
    // Files the previous deployment's own install or build rewrote are not someone's edits.
    // Everything else that differs from the commit still stops the deployment.
    let generated: string[] = []
    let generatedByTimestamp = false
    let previousRelease: { build_changes: BuildChanges | null; started_at: string | null; finished_at: string | null } | undefined | null = null
    const lastRelease = async () => previousRelease !== null ? previousRelease : previousRelease = (await query<{ build_changes: BuildChanges | null; started_at: string | null; finished_at: string | null }>(
      'select d.build_changes,d.started_at,d.finished_at from projects p join deployments d on d.id=p.active_deployment_id where p.id=$1', [project.id])).rows[0]
    if (existsSync(path.join(project.root_path, '.git'))) {
      const local = await inspectLocalChanges(command => git(command, project.root_path), project.root_path)
      if (local.paths.length || local.complex.length) {
        const last = await lastRelease()
        const classified = classifyLocalChanges({ paths: local.paths, hashes: local.hashes, mtimes: local.mtimes, contentChanged: local.contentChanged, manifest: last?.build_changes ?? null,
          window: last?.started_at && last.finished_at ? { from: Date.parse(last.started_at), to: Date.parse(last.finished_at) } : null })
        const unexplained = [...local.complex, ...classified.unexplained]
        if (unexplained.length) throw new Error(localChangesMessage(unexplained))
        generated = classified.generated
        generatedByTimestamp = classified.inferred
        await append(`[checkout] ${generated.length} committed file${generated.length === 1 ? ' was' : 's were'} rewritten by the last deployment's own install or build, not edited by hand: ${generated.slice(0, 8).join(', ')}${generated.length > 8 ? `, and ${generated.length - 8} more` : ''}. This deployment regenerates ${generated.length === 1 ? 'it' : 'them'}
`)
      }
    }
    const originalFingerprint = await sourceFingerprint(project.root_path, git)
    // Folder permissions are an OS operation, never a Git invocation carrying repository credentials.
    await release.prepare(git, (command, cwd) => runCommand(command, cwd, 60_000, undefined, undefined, false))
    await query('UPDATE deployments SET release_path=$1 WHERE id=$2', [release.base, deploymentId])
    await append('[release] Candidate: ' + root + '\n')
    if (!existsSync(path.join(root, '.git'))) {
      await loggedGit(`git clone --branch "${branch}" "${repoUrl}" "${root}"`, path.dirname(root))
    }
    // Authenticated clone/fetch URLs are ephemeral. Never persist a connection
    // token in the application's .git/config after deployment preparation.
    await loggedGit(`git remote set-url origin "${project.repo_url}"`)
    await stage('checkout')
    if (existsSync(path.join(root, '.git'))) {
      // The candidate is a fresh copy, so Git re-reads every file instead of trusting cached timestamps.
      // That can reveal differences the live checkout hides, such as corrupted line endings.
      const copied = await inspectLocalChanges(command => git(command), root)
      const known = new Set(generated)
      const revealed = copied.paths.filter(file => !known.has(file))
      if (revealed.length || copied.complex.length) {
        // File times were reset by the copy, so only content rules apply here.
        const classified = classifyLocalChanges({ paths: revealed, hashes: copied.hashes, mtimes: copied.mtimes, contentChanged: copied.contentChanged,
          manifest: (await lastRelease())?.build_changes ?? null, window: null })
        const unexplained = [...copied.complex, ...classified.unexplained]
        if (unexplained.length) throw new Error(localChangesMessage(unexplained))
        generated = [...generated, ...classified.generated]
        generatedByTimestamp = generatedByTimestamp || classified.inferred
        await append(`[checkout] ${classified.generated.length} more committed file${classified.generated.length === 1 ? ' differs' : 's differ'} from the commit only in line endings or as tool output, not by a hand edit: ${classified.generated.slice(0, 8).join(', ')}${classified.generated.length > 8 ? `, and ${classified.generated.length - 8} more` : ''}
`)
      }
    }
    if (generated.length) {
      // Candidate only: the live checkout keeps its files until the new release is verified.
      const backup = generatedByTimestamp ? path.join(release.base, 'local-changes') : undefined
      await restoreGeneratedFiles(command => git(command), root, generated, backup)
      if (backup) await append(`[checkout] Recognised as build, npm or line-ending output without a recorded fingerprint. Copies of the current files are kept in ${backup}
`)
    }
    await loggedGit(`git fetch "${repoUrl}" "+refs/heads/${branch}:refs/remotes/origin/${branch}"`)
    if (options.commitSha) {
      if (options.trigger === 'promote') {
        // Staging and production share a branch, so production moves to exactly the commit staging ran.
        // The candidate still points at the commit production runs now; never move production backwards.
        if ((await git(`git merge-base --is-ancestor "${options.commitSha}" "origin/${branch}"`)).code) {
          throw new Error(`The commit staging is running is not on ${branch}. Redeploy staging, then promote again`)
        }
        if ((await git(`git merge-base --is-ancestor "${options.commitSha}" HEAD`)).code === 0) {
          throw new Error('Production already includes the commit staging is running; there is nothing to promote')
        }
        await append(`[checkout] Promoting ${options.commitSha.slice(0, 7)}, the commit staging is running\n`)
      }
      await loggedGit(`git checkout --no-overwrite-ignore "${options.commitSha}"`)
    } else {
      await loggedGit(`git checkout --no-overwrite-ignore "${branch}"`)
      await syncDeploymentCheckout('origin/' + branch, command => git(command), append)
      if (options.mergeBranch) {
        const mergeBranch = options.mergeBranch
        await loggedGit(`git fetch "${repoUrl}" "+refs/heads/${mergeBranch}:refs/remotes/origin/${mergeBranch}"`)
        // Promote what was tested: the commit staging is running, not whatever is newest on its branch.
        if (options.mergeCommit) {
          if ((await git(`git merge-base --is-ancestor "${options.mergeCommit}" "origin/${mergeBranch}"`)).code) {
            throw new Error(`The commit staging is running is no longer on ${mergeBranch}. Redeploy staging, then promote again`)
          }
          await append(`[checkout] Promoting ${options.mergeCommit.slice(0, 7)}, the commit staging is running, not the newest commit on ${mergeBranch}\n`)
        }
        const mergeTarget = options.mergeCommit || `origin/${mergeBranch}`
        const mergeLabel = options.mergeCommit ? `${mergeBranch} (${options.mergeCommit.slice(0, 7)})` : mergeBranch
        const merged = await git(`git merge "${mergeTarget}" --no-autostash --no-overwrite-ignore --no-edit -m "Promote ${mergeLabel} to ${branch}"`)
        await append(merged.output)
        if (merged.code) { await git('git merge --abort'); throw new Error('Promotion merge conflict; resolve the branches before retrying') }
      }
    }
    const sha = (await git('git rev-parse HEAD')).output.trim()
    await query('UPDATE deployments SET commit_sha=$1,branch=$2 WHERE id=$3', [sha, branch, deploymentId])
    const candidateProject = { ...project, root_path: root }
    await prepareDeploymentProject(candidateProject, append)
    Object.assign(project, { project_type: candidateProject.project_type, install_cmd: candidateProject.install_cmd,
      build_cmd: candidateProject.build_cmd, start_cmd: candidateProject.start_cmd })
    getPm2StartCommand(project, project.root_path)
    let packageScripts: Record<string, string> | undefined
    try { packageScripts = JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')).scripts } catch { /* Non-Node projects have no package file. */ }
    const startupWarning = customStartupWarning(project.project_type, project.start_cmd, packageScripts)
    if (startupWarning) throw new Error(startupWarning)
    const startCommand = getStartCommand(project)
    if (startCommand) managedStartCommand(startCommand, normalizeProjectType(project.project_type), project.port)
    // Managed values (vault, then databases) are applied over the .env files, at build and at runtime.
    const databaseEnv = { ...await projectVaultEnv(project.id, root, project.project_type, 'deploy'), ...await getProjectDatabaseEnv(project.id), ...await getProjectDataServiceEnv(project.id) }
    const projectEnv = { ...loadProjectEnvFile(root, project.project_type), ...databaseEnv,
      ...projectRuntimeEnvironment(project.runtime_versions), ...getProjectPortEnvironment(project.project_type, project.port),
      BRANCH: branch, npm_config_prefer_offline: 'true', npm_config_audit: 'false', npm_config_fund: 'false' }
    const initialFileEnv = JSON.stringify(loadProjectEnvFile(project.root_path, project.project_type))
    const execute = (command: string, env: Record<string, string> = projectEnv, cwd = root) =>
      runDeploymentCommand(command, cwd, env, chunk => { void append(chunk).catch(() => {}) }, check)
    const inspect = (command: string) => runDeploymentCommand(command, root, { ...projectEnv, NODE_ENV: 'development' },
      () => {}, check, 0)
    // An administrator can deliberately deploy past the gate: for this one deployment, or for
    // this app for a period. The audit still runs and every finding is still logged.
    const gate = (await query<{ off: boolean | null; reason: string | null }>(
      'select (security_gate_off_until > now()) as off, security_gate_off_reason as reason from projects where id=$1', [project.id])).rows[0]
    const riskAccepted = options.acceptSecurityRisk ? { reason: cleanReason(options.acceptSecurityRisk.reason), source: 'this deployment' }
      : gate?.off ? { reason: cleanReason(gate.reason), source: 'this app' } : null
    let securityOverridden = false
    const overrideGate = async (problem: string) => {
      securityOverridden = true
      await append(`[security] OVERRIDE: ${problem.replace(/\s*Review npm audit and update dependencies$/, '')}\n`
        + `[security] OVERRIDE: continuing because an administrator turned the security gate off for ${riskAccepted!.source}. Reason given: ${riskAccepted!.reason || 'none recorded'}\n`
        + '[security] OVERRIDE: whatever the audit reported above goes online with this release. Update the packages and redeploy to remove the exposure\n')
    }
    const checkAudit = async (audit: { code: number; output: string }) => {
      const accepted: string[] = []
      let counts: Record<string, number>
      try {
        counts = assertAuditPassed(audit, 'production dependencies', { projectId: project.id,
          exceptions: loadAuditExceptions(), accepted: entry => accepted.push(
            `[security] EXCEPTION: ${entry.package} ${entry.advisory}; expires ${entry.expiresAt}; reason: ${entry.reason}\n`) })
      } catch (error) {
        if (!riskAccepted) throw error
        await overrideGate((error as Error).message)
        return { low: 0, moderate: 0, high: 0, critical: 0 } as Record<string, number>
      }
      for (const message of accepted) await append(message)
      if (accepted.length) await append(`[security] Accepted findings: ${counts.exceptedHigh} high, ${counts.exceptedCritical} critical; vulnerable dependencies remain present\n`)
      return counts
    }
    // Reject vulnerable committed inputs before installation or builds. The
    // final candidate is audited again because scripts can change dependencies.
    if (existsSync(path.join(root, 'package.json')) && (existsSync(path.join(root, 'package-lock.json')) || existsSync(path.join(root, 'npm-shrinkwrap.json')))) {
      await stage('security')
      await append('[security] Checking committed dependencies before installation\n')
      const audit = await inspect('npm audit --json --package-lock-only --omit=dev --audit-level=high')
      const findings = formatAuditFindings(audit.output)
      if (findings) await append(findings)
      await checkAudit(audit)
      await append(securityOverridden
        ? '[security] Committed dependency audit did not pass; continuing under the override. The final candidate is checked again\n'
        : '[security] Committed dependency audit passed; final candidate will be checked again\n')
    }
    const prepared = async (command: string) => {
      const run = (cmd: string) => runPreparedDeploymentCommand(cmd, root,
        value => execute(value, { ...projectEnv, NODE_ENV: 'development' }), append, check)
      if (localNpmInstall(command)) {
        await stage('dependencies')
        return installWithDependencyCache({ command, root, cacheRoot: release.cache,
          env: { ...projectEnv, NODE_ENV: 'development' }, execute: run,
          executeInstall: cmd => withInstallationSlot(() => run(cmd), append, check),
          inspect, append, checkCancelled: check })
      }
      if (/\b(?:npm(?:\.cmd)?\s+(?:ci|install|i)\b|composer\s+(?:install|update)\b|go\s+mod\s+download\b)/i.test(command)) {
        await stage('dependencies')
        return withInstallationSlot(() => run(command), append, check)
      }
      return run(command)
    }
    const script = project.deploy_script?.trim()
    if (script) {
      await stage('script')
      await executeDeploymentScript(script, branch, prepared, append)
    } else {
      const install = await getInstallCommand(candidateProject)
      if (install && (await prepared(install)).code) throw new Error('Install failed')
    }
    if (!script) {
      if (project.pre_deploy_cmd) {
        await stage('pre-deploy')
        if ((await execute(project.pre_deploy_cmd)).code) throw new Error('Pre-deploy command failed')
      }
      await stage('build')
      const build = await getBuildCommand(candidateProject, command => execute(command), append)
      if (build) {
        // Start from the current release's framework build cache; it is many times faster than a cold build.
        const seeded = await seedBuildCache(project.root_path, root, append)
        // Builds take turns and wait for free memory, so they cannot starve the running apps.
        let built = await withBuildSlot(() => execute(build), append, check)
        if (built.code && seeded.length) {
          await append('[build] Build failed with the reused cache; retrying once from scratch\n')
          await discardSeededCaches(seeded)
          built = await withBuildSlot(() => execute(build), append, check)
        }
        if (built.code) throw new Error('Build failed')
      }
    }
    // Every final candidate is audited, including cache hits and custom deployment scripts.
    await stage('security')
    if (existsSync(path.join(root, 'package.json'))) {
      if (!existsSync(path.join(root, 'package-lock.json')) && !existsSync(path.join(root, 'npm-shrinkwrap.json'))) {
        throw new Error('Security gate requires an npm lockfile. Commit package-lock.json before deployment')
      }
      const audit = await inspect('npm audit --json --package-lock-only --omit=dev --audit-level=high')
      const findings = formatAuditFindings(audit.output)
      if (findings) await append(findings)
      const overriddenBefore = securityOverridden
      securityOverridden = false
      const counts = await checkAudit(audit)
      const finalOverridden = securityOverridden
      securityOverridden = overriddenBefore || finalOverridden
      await append(finalOverridden
        ? '[security] Production dependency audit did NOT pass; released anyway under the override\n'
        : `[security] Production dependency audit ${counts.exceptedHigh || counts.exceptedCritical ? 'approved with exceptions' : 'passed'}: ${counts.low} low, ${counts.moderate} moderate, 0 unaccepted high/critical\n`)
      // 'overridden' means the release went out with findings the gate would have blocked.
      await query('UPDATE deployments SET security_status=$1 WHERE id=$2', [finalOverridden ? 'overridden' : 'passed', deploymentId])
    } else {
      await query("UPDATE deployments SET security_status='not_applicable' WHERE id=$1", [deploymentId])
      await append('[security] npm audit not applicable: no Node dependency manifest\n')
    }
    if (existsSync(path.join(root, 'composer.lock'))) {
      if ((await inspect('composer audit --locked --no-interaction')).code) {
        if (!riskAccepted) throw new Error('Composer security audit failed; release blocked')
        await overrideGate('Composer security audit failed.')
        await query("UPDATE deployments SET security_status='overridden' WHERE id=$1", [deploymentId])
      } else await append('[security] Composer audit passed\n')
    }
    // Remember what this deployment's own commands changed, so the next one does not mistake it for local edits.
    if (existsSync(path.join(root, '.git'))) {
      const buildChanges = await recordBuildChanges(command => git(command), root)
      await query('UPDATE deployments SET build_changes=$1 WHERE id=$2', [JSON.stringify(buildChanges), deploymentId])
      const changed = Object.keys(buildChanges)
      if (changed.length) await append(`[release] The install or build rewrote ${changed.length} committed file${changed.length === 1 ? '' : 's'} (${changed.slice(0, 8).join(', ')}${changed.length > 8 ? ', …' : ''}). Recorded so the next deployment regenerates ${changed.length === 1 ? 'it' : 'them'} instead of stopping
`)
    }
    check()
    if (await sourceFingerprint(project.root_path, git) !== originalFingerprint) throw new Error('Live source changed during build; candidate not activated')
    if (initialFileEnv !== JSON.stringify(loadProjectEnvFile(project.root_path, project.project_type))) throw new Error('Application environment changed during build; retry with the current configuration')
    if (initialFileEnv !== '{}' && initialFileEnv !== JSON.stringify(loadProjectEnvFile(root, project.project_type))) throw new Error('Deployment commands changed private environment files. Apply environment changes in Manager before rebuilding')
    // Check that GitHub would accept the promotion, without moving the branch yet. The real push
    // happens only once production is live and healthy, so a failed start never leaves GitHub ahead.
    if (options.mergeBranch) await loggedGit(`git push --dry-run "${repoUrl}" "${branch}"`)

    // Prove that the built candidate can actually boot and answer HTTP before
    // changing the live directory or stopping the current process.
    if (options.healthCheck === false) {
      await append('[health] HTTP readiness checks disabled by operator for this deployment; application readiness will not be verified\n')
    }
    if (project.port && options.preflight === false && options.healthCheck !== false) {
      await append('[preflight] Skipped by operator for this deployment; final health check and rollback remain enabled\n')
    }
    if (project.port && options.preflight !== false && options.healthCheck !== false) {
      await stage('preflight')
      previewPort = await allocateTemporaryPort()
      previewName = `${project.pm2_name}:candidate:${deploymentId.slice(0, 8)}`
      const previewProject = { ...project, port: previewPort, pm2_name: previewName }
      const previewEnv = getRuntimeEnv(previewProject, root, databaseEnv)
      await append(`[preflight] Starting candidate on temporary port ${previewPort}; current release remains online\n`)
      await pm2(getPm2StartCommand(previewProject, root), root, previewEnv)
      previewRunning = true
      const previewHealth = await waitForDeploymentHealth(previewPort, { ...await applicationHealthProfile(project.pm2_name),
        checkProcess: timeout => getPm2ProcessStatus(previewName!, timeout), checkCancelled: check, onProgress: append })
      if (!previewHealth.healthy) throw new Error(await runtimeFailure(previewName, previewEnv,
        'Candidate preflight failed: ' + (previewHealth.reason || 'health check failed')))
      await append('[preflight] Candidate boot and HTTP health verified before activation\n')
      const domains = await query<{ hostname: string }>('select hostname from project_domains where project_id=$1 order by hostname', [project.id])
      projectDomains = domains.rows.map(row => row.hostname)
      if (!projectDomains.length || process.platform === 'win32') {
        await stopService(previewName, 'delete', normalizeProjectType(project.project_type) === 'laravel', root)
        previewRunning = false
        await append('[preflight] Verified candidate process shutdown before activation; current release remains online\n')
      }
    }
    previousStatus = await getPm2ProcessStatus(project.pm2_name, 15_000)
    if (!previousStatus) throw new Error('Cannot inspect current PM2 service')
    if (previousStatus !== 'missing') {
      const snapshot = await runCommand('pm2 jlist', undefined, 15_000)
      if (snapshot.code) throw new Error('Cannot capture the current service for rollback')
      const process = (JSON.parse(snapshot.output) as Array<{ name: string; pm2_env: Record<string, any> }>).find(item => item.name === project.pm2_name)
      const current = process?.pm2_env
      if (!current?.pm_exec_path || !current.pm_cwd) throw new Error('Incomplete PM2 process configuration; refusing activation without a rollback definition')
      const settings = Object.fromEntries(['args', 'node_args', 'instances', 'watch', 'ignore_watch', 'autorestart', 'max_memory_restart', 'kill_timeout', 'shutdown_with_message', 'listen_timeout', 'wait_ready', 'restart_delay', 'exp_backoff_restart_delay', 'log_date_format', 'merge_logs'].filter(key => current[key] !== undefined).map(key => [key, current[key]]))
      previousProcessFile = path.join(release.base, 'pm2-previous.config.json')
      // This generated file stays in the ACL-protected workspace and is never streamed to logs.
      await writeFile(previousProcessFile, JSON.stringify({ apps: [{ ...settings, name: project.pm2_name,
        script: current.pm_exec_path, cwd: current.pm_cwd, interpreter: current.exec_interpreter,
        exec_mode: current.exec_mode, env: current.env, out_file: current.pm_out_log_path, error_file: current.pm_err_log_path }] }))
    }
    // Pause admission of new project cron jobs, but give a short in-flight job time
    // to finish instead of discarding a fully verified candidate because of a race.
    const cronWaitStarted = Date.now()
    const cronWaitLimit = 5 * 60_000
    let cronNoticeSent = false
    let lastCronProgress = 0
    while (true) {
      check()
      const cron = await beginReleaseActivation(project.id, project.root_path, deploymentId)
      if (!cron) break
      const elapsed = Date.now() - cronWaitStarted
      if (!cronNoticeSent) {
        cronNoticeSent = true
        await query("update deployments set phase='waiting_cron' where id=$1", [deploymentId])
        await append(`[activation] Waiting for project cron job "${cron.name}" to finish; verified candidate remains ready and current release stays online\n`)
        await sendNotification(`Deployment waiting: ${project.name}`, `Project cron job "${cron.name}" is running. Activation will wait up to five minutes while the current release remains online.`, 'warning', [
          { name: 'Application', value: project.name },
          { name: 'Cron job', value: cron.name },
          { name: 'Trigger', value: options.trigger },
        ])
      } else if (elapsed - lastCronProgress >= 30_000) {
        lastCronProgress = elapsed
        await append(`[activation] Cron job still running (${Math.floor(elapsed / 1000)}s); activation has not started\n`)
      }
      if (elapsed >= cronWaitLimit) throw new Error(`Project cron job "${cron.name}" is still running after five minutes; current release was preserved`)
      await new Promise(resolve => setTimeout(resolve, 2_000))
    }
    if (cronNoticeSent) await append(`[activation] Project cron job finished; continuing with atomic activation\n`)
    await append('[stage] activate\n')
    const workers = await query<{ pm2_name: string }>('select pm2_name from workers where lower(working_directory)=lower($1)', [project.root_path])
    for (const worker of workers.rows) {
      if (!/^[A-Za-z0-9._:-]+$/.test(worker.pm2_name)) throw new Error('Invalid project worker PM2 name')
      if (await getPm2ProcessStatus(worker.pm2_name, 15_000) === 'online') {
        pausedWorkers.push(worker.pm2_name)
        await stopService(worker.pm2_name, 'stop')
      }
    }
    if (previewRunning && previewPort && projectDomains.length) {
      await append('[handoff] Routing managed domains to the verified candidate before stopping the previous release\n')
      await updateCaddyDomainsStrict(projectDomains, previewPort)
      caddyOnPreview = true
    }
    activating = true
    await stopService(project.pm2_name, 'delete', normalizeProjectType(project.project_type) === 'laravel')
    if (release.activationMode === 'contents') await append('[release] Keeping the Windows project root and persistent data in place; activating code with a rollback journal\n')
    try {
      await release.activate(async () => {
        check()
        await recoverProjectTerminalLocks(project.root_path, append)
      })
    } catch (error) {
      if (release.activationMode === 'contents') await logProjectDirectoryHandles(project.root_path, append)
      throw error
    }
    const runtimeEnv = getRuntimeEnv(project, project.root_path, databaseEnv)
    // Laravel caches embed absolute paths and must be generated at the stable runtime location.
    if (normalizeProjectType(project.project_type) === 'laravel') {
      for (const command of ['php artisan config:clear', 'php artisan route:clear', 'php artisan view:clear', 'php artisan config:cache', 'php artisan route:cache', 'php artisan view:cache']) {
        if ((await execute(command, runtimeEnv, project.root_path)).code) throw new Error('Laravel activation cache generation failed')
      }
    }
    await pm2(getPm2StartCommand(project, project.root_path), project.root_path, runtimeEnv)
    await stage('health')
    if (project.port && options.healthCheck !== false) {
      const health = await waitForDeploymentHealth(project.port, { ...await applicationHealthProfile(project.pm2_name),
        checkProcess: timeout => getPm2ProcessStatus(project.pm2_name, timeout), checkCancelled: check, onProgress: append })
      if (!health.healthy) throw new Error(await runtimeFailure(project.pm2_name, runtimeEnv, health.reason || 'Candidate health check failed'))
      await append('[health] OK\n')
    }
    if (caddyOnPreview && project.port) {
      await updateCaddyDomainsStrict(projectDomains, project.port)
      caddyOnPreview = false
      await append('[handoff] Managed domains switched to the verified release on its stable port\n')
    }
    if (previewRunning && previewName) {
      await stopService(previewName, 'delete', normalizeProjectType(project.project_type) === 'laravel', root)
      previewRunning = false
    }
    await query('UPDATE projects SET active_deployment_id=$1 WHERE id=$2', [deploymentId, project.id])
    accepted = true
    await release.complete()
    for (const name of pausedWorkers) await pm2(`pm2 restart "${name}"`)
    pausedWorkers.length = 0
    if (!script && project.post_deploy_cmd) {
      const post = await execute(project.post_deploy_cmd, runtimeEnv, project.root_path)
      if (post.code) await append('[post-deploy] Command failed; activated release remains active\n')
    }
    await pm2('pm2 save')
    await append('[release] Active on original port; previous source retained at ' + release.previous + '\n')
    if (options.mergeBranch) {
      // Production is live and healthy; now make the branch on the Git server match it. The deployment is still
      // marked as running, so the push webhook cannot start a second deployment of the same commit.
      const pushed = await git(`git push "${repoUrl}" "${branch}"`, project.root_path)
      await append(pushed.output)
      await append(pushed.code === 0
        ? `[release] ${branch} on the Git server now matches what production runs\n`
        : `[release] WARNING: production is live on the promoted code, but the Git server did not accept the push to ${branch}. Push ${branch} from ${project.root_path} before anyone else pushes to it; otherwise the next deployment will not include this promotion\n`)
    }
    await flush()
    await query("UPDATE deployments SET status='success',phase='complete',finished_at=now(),log=$1 WHERE id=$2", [log, deploymentId])
    void notifyDeploy({ projectName: project.name, status: 'success', trigger: options.trigger, durationMs: Date.now() - started, commitSha: sha })
    return { deploymentId, status: 'success', log, commitSha: sha }
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Deployment failed'
    cancelledDeployments.delete(deploymentId)
    await append('\n[error] ' + message + '\n')
    if (activating && !accepted) {
      try {
        await append('[rollback] Restoring previous application directory and service; database migrations are not reversed\n')
        await stopService(project.pm2_name, 'delete', normalizeProjectType(project.project_type) === 'laravel')
        await release.rollback()
        if (previousProcessFile) {
          await pm2(`pm2 start "${previousProcessFile}" --only "${project.pm2_name}"`)
          if (previousStatus === 'stopped') await pm2(`pm2 stop "${project.pm2_name}"`)
          if (previousStatus === 'online' && project.port) {
            const restored = await waitForDeploymentHealth(project.port, { ...await applicationHealthProfile(project.pm2_name), checkProcess: timeout => getPm2ProcessStatus(project.pm2_name, timeout), checkCancelled: () => {}, onProgress: append })
            if (!restored.healthy) throw new Error('Previous process did not recover: ' + restored.reason)
            await append('[rollback] Previous release health verified\n')
          }
        }
        await pm2('pm2 save')
      } catch (recoveryError) {
        recoverable = false
        await append('[rollback] Recovery requires attention: ' + (recoveryError as Error).message + '\n')
      }
    } else if (!accepted) {
      if (existsSync(release.candidate)) {
        await append('[release] Current application was not replaced; failed candidate retained for inspection\n')
      } else if (existsSync(release.base)) {
        await append('[release] Current application was not replaced; incomplete release workspace retained for inspection\n')
      } else {
        await append('[release] Current application was not replaced; no release candidate was created\n')
      }
    }
    for (const name of recoverable ? pausedWorkers : []) {
      try { await pm2(`pm2 restart "${name}"`) } catch { await append('[worker] Restart requires attention: ' + name + '\n') }
    }
    if (caddyOnPreview && project.port && recoverable) {
      try {
        await updateCaddyDomainsStrict(projectDomains, project.port)
        caddyOnPreview = false
        await append('[rollback] Managed domains returned to the previous healthy release\n')
      } catch (caddyError) {
        recoverable = false
        await append('[rollback] Proxy recovery requires attention: ' + (caddyError as Error).message + '\n')
      }
    }
    if (previewRunning && previewName && !caddyOnPreview) {
      try { await stopService(previewName, 'delete', normalizeProjectType(project.project_type) === 'laravel', root) } catch { await append('[preflight] Candidate cleanup requires attention\n') }
      previewRunning = false
    }
    // A failed buffered write must not prevent rollback or the final full-log retry.
    await logWriter.flush().catch(() => {})
    await query(`UPDATE deployments SET status=$1,phase=$2,security_status=case when phase='security' then 'failed' else security_status end,finished_at=now(),log=$3 WHERE id=$4`,
      [accepted ? 'success' : 'failed', accepted ? 'complete_with_warning' : 'failed', log, deploymentId])
    void notifyDeploy({ projectName: project.name, status: accepted ? 'success' : 'failed', trigger: options.trigger,
      durationMs: Date.now() - started, error: message })
    return { deploymentId, status: accepted ? 'success' : 'failed', log }
  } finally {
    await logWriter.close().catch(() => {})
    activeDeployments.delete(deploymentId)
    cancelledDeployments.delete(deploymentId)
  }
}


const portFree = (port: number) => new Promise<boolean>(resolve => {
  const socket = net.connect({ host: '127.0.0.1', port })
  socket.once('connect', () => { socket.destroy(); resolve(false) })
  socket.once('error', () => resolve(true))
  socket.setTimeout(2000, () => { socket.destroy(); resolve(false) })
})

async function waitForPortFree(port: number | null, limitMs = 30_000) {
  if (!port) return true
  const started = Date.now()
  while (Date.now() - started < limitMs) {
    if (await portFree(port)) return true
    await new Promise(resolve => setTimeout(resolve, 1000))
  }
  return false
}

export interface StartMethodResult { method: 'direct' | 'runner'; healthy: boolean; reason: string | null; restored: boolean }

/**
 * Restarts an app with a different start method. The app is offline for a few seconds, like a
 * restart. If it does not come back healthy, it is started again the way it was, and the method
 * is not changed.
 */
export async function switchStartMethod(projectId: string, method: 'direct' | 'runner', onProgress?: (message: string) => void | Promise<void>): Promise<StartMethodResult> {
  const { rows } = await query<DeployProject>(
    `select id, name, repo_url, default_branch, project_type, root_path, install_cmd, build_cmd, deploy_script, start_cmd, pre_deploy_cmd, post_deploy_cmd,
            runtime_versions, pm2_name, port, github_connection_id from projects where id=$1`, [projectId])
  const base = rows[0]
  if (!base) throw new Error('Application not found')
  if (!/^[A-Za-z0-9._-]+$/.test(base.pm2_name)) throw new Error('Invalid PM2 application name')
  Object.assign(base, await appStartSettings(projectId))
  if (method === 'direct') {
    const plan = directStartPlan(base, base.root_path)
    if (!plan.direct) throw new Error(`This app cannot start directly: ${plan.reason}`)
  }

  const release = await acquireProjectOperation(projectId)
  try {
    const snapshot = await runCommand('pm2 jlist', undefined, 15_000)
    if (snapshot.code) throw new Error('Cannot read the PM2 process list')
    const current = (JSON.parse(snapshot.output.slice(snapshot.output.indexOf('['))) as Array<{ name: string; pm2_env: { status?: string; pm_cwd?: string } }>).find(item => item.name === base.pm2_name)
    if (!current) throw new Error('The app is not running under PM2')
    if (!current.pm2_env.pm_cwd || path.resolve(current.pm2_env.pm_cwd).toLowerCase() !== path.resolve(base.root_path).toLowerCase()) throw new Error('The PM2 process does not belong to this app folder')
    if (current.pm2_env.status !== 'online') throw new Error('Start the app first; only a running app can be switched')

    const databaseEnv = { ...await projectVaultEnv(projectId, base.root_path, base.project_type, 'restart'), ...await getProjectDatabaseEnv(projectId), ...await getProjectDataServiceEnv(projectId) }
    const previous = { ...base }
    const next = { ...base, start_method: method === 'direct' ? 'direct' : null }
    const startWith = async (project: DeployProject) => {
      const env = getRuntimeEnv(project, project.root_path, databaseEnv)
      const started = await runCommand(getPm2StartCommand(project, project.root_path), project.root_path, 60_000, undefined, env, false)
      if (started.code) return { healthy: false, reason: 'PM2 could not start the application' }
      if (project.port) {
        const health = await waitForDeploymentHealth(project.port, { ...await applicationHealthProfile(project.pm2_name), checkProcess: timeout => getPm2ProcessStatus(project.pm2_name, timeout), onProgress })
        return { healthy: health.healthy, reason: health.healthy ? null : health.reason || 'Health check failed' }
      }
      await new Promise(resolve => setTimeout(resolve, 5000))
      const status = await getPm2ProcessStatus(project.pm2_name, 15_000)
      return { healthy: status === 'online', reason: status === 'online' ? null : `Process is ${status || 'unknown'}` }
    }
    const stop = async () => {
      await runCommand(`pm2 delete "${base.pm2_name}"`, base.root_path, 60_000)
      // Never start the next copy while the old one still holds the port.
      if (!await waitForPortFree(base.port)) throw new Error(`Port ${base.port} is still in use after stopping the app`)
    }

    await onProgress?.(`Stopping ${base.name}`)
    await stop()
    await onProgress?.(method === 'direct' ? 'Starting it directly under PM2' : 'Starting it through the runner')
    const result = await startWith(next)
    if (result.healthy) {
      await query('update projects set start_method=$2 where id=$1', [projectId, next.start_method])
      await runCommand('pm2 save', undefined, 30_000)
      return { method, healthy: true, reason: null, restored: false }
    }

    await onProgress?.('It did not come back healthy; starting it the way it was')
    await stop().catch(() => undefined)
    const restored = await startWith(previous)
    if (restored.healthy) await runCommand('pm2 save', undefined, 30_000)
    return { method, healthy: false, reason: result.reason, restored: restored.healthy }
  } finally { await release() }
}
