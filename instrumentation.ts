export async function register() {
  if (process.env.MANAGER_PREVIEW === '1') return
  // Keep Node-only imports inside the runtime branch so Next can omit them
  // when compiling its Edge instrumentation entry point.
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { maintenance } = await import('@/lib/update-maintenance')
    if (!maintenance()) { await initialize(); return }
    // Start HTTP readiness while the independent worker checks the new release.
    // Schedulers, migrations and proxy changes wait until activation is committed.
    const timer=setInterval(() => {
      if (!maintenance()) { clearInterval(timer); void initialize() }
    },2000)
  }
}

async function initialize() {
  // An isolated release preview must not run schedulers, migrations, job recovery
  // or proxy rewrites against the production control plane.
  if (process.env.MANAGER_PREVIEW === '1') return
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { maintenance, updateProtected } = await import('@/lib/update-maintenance')
    const tick = (name: string, work: () => Promise<unknown>) => {
      if (!maintenance()) void updateProtected(name, work).catch(error => console.error('[System] Background operation failed:', error))
    }
    const { seedSettingsFromEnv } = await import('@/lib/settings')
    await seedSettingsFromEnv()

    // Cleanup orphaned deployments
    try {
      const { cleanupOrphanedDeployments } = await import('@/lib/cleanup')
      await cleanupOrphanedDeployments()
    } catch (err) {
      console.error('[System] Failed to cleanup orphaned deployments:', err)
    }

    // Per-database backup schedules, with the legacy nightly setting as fallback.
    try {
      const { backupSchedulerTick } = await import('@/lib/backups')
      const { recoverInterruptedBackupSchedules } = await import('@/lib/backup-schedules')
      const { dataServiceBackupSchedulerTick, recoverInterruptedDataServiceBackups } = await import('@/lib/data-service-backups')
      await recoverInterruptedBackupSchedules()
      await recoverInterruptedDataServiceBackups()
      setInterval(() => tick('Scheduled backups', backupSchedulerTick), 60_000)
      setInterval(() => tick('Data service backups', dataServiceBackupSchedulerTick), 60_000)
      tick('Scheduled backups', backupSchedulerTick)
      tick('Data service backups', dataServiceBackupSchedulerTick)
    } catch (err) {
      console.error('[System] Failed to start backup scheduler:', err)
    }

    try {
      const { query } = await import('@/lib/db')
      await query('alter table projects add column if not exists auto_deploy boolean not null default false')
      await query('alter table projects alter column auto_deploy set default false')
      await query('alter table projects add column if not exists deploy_script text')
    } catch (err) {
      console.error('[System] Failed to ensure project deployment schema:', err)
    }

    try {
      const { migrateLegacyGitHubConnection } = await import('@/lib/github-connections')
      await migrateLegacyGitHubConnection()
    } catch (err) {
      console.error('[System] Failed to initialize GitHub connections:', err)
    }

    try {
      const { ensureProjectDatabaseSchema } = await import('@/lib/project-databases')
      await ensureProjectDatabaseSchema()
    } catch (err) {
      console.error('[System] Failed to initialize project databases:', err)
    }

    try {
      const { ensureDataServicesSchema } = await import('@/lib/data-services')
      await ensureDataServicesSchema()
    } catch (err) {
      console.error('[System] Failed to initialize data services:', err)
    }

    try {
      const { recoverInterruptedDataMigrations } = await import('@/lib/data-migrations')
      await recoverInterruptedDataMigrations()
    } catch (err) {
      console.error('[System] Failed to initialize database migrations:', err)
    }

    try {
      const { recoverInterruptedRuntimeJobs } = await import('@/lib/runtimes')
      await recoverInterruptedRuntimeJobs()
    } catch (err) {
      console.error('[System] Failed to initialize runtime jobs:', err)
    }

    try {
      const { ensureCloudflareSchema } = await import('@/lib/cloudflare')
      await ensureCloudflareSchema()
    } catch (err) {
      console.error('[System] Failed to initialize Cloudflare and domain schema:', err)
    }

    try {
      const { updateCaddy } = await import('@/lib/caddy')
      await updateCaddy(process.env.MANAGER_DOMAIN || 'deploy.smartcloudgh.com', Number(process.env.MANAGER_PORT || 4000))
    } catch (err) {
      console.error('[System] Failed to refresh Manager proxy routes:', err)
    }

    // A database move cut short by a restart is marked so its page says what to check.
    try {
      const { recoverInterruptedMoves } = await import('@/lib/database-move')
      await recoverInterruptedMoves()
    } catch (err) {
      console.error('[System] Failed to check database moves:', err)
    }

    // Expired deployment files are reclaimed daily, under the same app locks as deployment admission.
    try {
      const { releaseCleanupTick } = await import('@/lib/release-cleanup')
      setInterval(() => tick('Release storage cleanup', releaseCleanupTick), 60 * 60_000)
      setTimeout(() => tick('Release storage cleanup', releaseCleanupTick), 90_000)
    } catch (err) { console.error('[System] Failed to start release cleanup:', err) }

    // Copy Manager-held credentials into Synergy Vault when VAULT_ENABLED is true.
    try {
      const { vaultSyncTick } = await import('@/lib/vault-sync')
      setInterval(() => tick('Vault sync', vaultSyncTick), 5 * 60_000)
      setTimeout(() => tick('Vault sync', vaultSyncTick), 60_000)
    } catch (err) { console.error('[System] Failed to start vault sync:', err) }

    // Memory is sampled every minute for the Memory page, its history and its warnings.
    try {
      const { remoteResourceTick } = await import('@/lib/remote-automation')
      setInterval(() => tick('Remote resources', remoteResourceTick), 15_000)
      const { remoteStorageSchedulerTick } = await import('@/lib/remote-storage')
      setInterval(() => tick('Remote database backups', remoteStorageSchedulerTick), 60_000)
    } catch (err) { console.error('[System] Failed to start remote resource scheduler:', err) }

    // Memory is sampled every minute for the Memory page, its history and its warnings.
    try {
      const { ensureServerMemorySchema, memorySamplerTick } = await import('@/lib/server-memory')
      await ensureServerMemorySchema()
      setInterval(() => tick('Memory sampling', memorySamplerTick), 60_000)
      setTimeout(() => tick('Memory sampling', memorySamplerTick), 15_000)
    } catch (err) {
      console.error('[System] Failed to start memory sampling:', err)
    }

    try {
      const { cronSchedulerTick, recoverInterruptedCronJobs } = await import('@/lib/cron-jobs')
      await recoverInterruptedCronJobs()
      setInterval(() => tick('Scheduled jobs', cronSchedulerTick), 15_000)
      tick('Scheduled jobs', cronSchedulerTick)
    } catch (err) {
      console.error('[System] Failed to start cron scheduler:', err)
    }
  }
}
