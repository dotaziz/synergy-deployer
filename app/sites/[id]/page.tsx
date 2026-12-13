'use client'
import {ConsoleCommands} from '@/components/app/console-commands'
import {completeCommand} from '../../../scripts/console-policy.cjs'
import { ConsoleTerminal } from '@/components/console-terminal'
import { ApplicationHealth } from '@/components/app/health-settings'
import { useServerHealth } from '@/components/server-health'
import { ApplicationRelease } from '@/components/workspace/application-release'
import { ApplicationTabs } from '@/components/workspace/application-tabs'
import { applicationHealthLabels, applicationState } from '@/lib/application-health'

import { AppToolGrid } from '@/components/app/app-tools'
import { DomainsPanel } from '@/components/app/domains-panel'
import { MemorySetting } from '@/components/app/memory-setting'
import { DeploymentScript } from '@/components/app/deployment-script'
import { DeploymentHooks } from '@/components/app/deployment-hooks'
import { ApplicationRemoval } from '@/components/app/application-removal'
import { ApplicationProcess } from '@/components/app/application-process'
import { RuntimeLogs } from '@/components/app/runtime-logs'
import { RuntimeView } from '@/components/app/runtime-view'
import { PromoteSheet } from '@/components/app/promote-sheet'
import { Section, StatusLine, roleLabels } from '@/components/app/section'
import { SecurityGateBanner, SecurityGateSetting, useSecurityGate } from '@/components/app/security-gate'
import { StackPanel } from '@/components/app/stack-panel'
import { StagingAsleepBanner, StagingSleepSetting } from '@/components/app/staging-sleep'
import { StoragePanel, providerMeta } from '@/components/app/storage-panel'
import { GitAutomation } from '@/components/app/git-automation'
import { AutoDeployControl } from '@/components/app/auto-deploy-control'
import { EnvironmentSettings } from '@/components/app/environment-settings'
import { AppShell } from '@/components/layout/app-shell'
import { useWorkspace } from '@/components/layout/workspace-provider'
import { ProjectSetup } from '@/components/project-setup'
import { RuntimeManager } from '@/components/runtime-manager'
import { DeploymentRow } from '@/components/synergy/deployment-row'
import { FrameworkAvatar } from '@/components/synergy/framework-logo'
import { EnvironmentBadge, type DeployStatus } from '@/components/synergy/status'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Tabs, TabsContent } from '@/components/ui/tabs'
import { relativeTime } from '@/lib/deployment-stages'
import { getProjectCommandOverrides, PROJECT_TYPES as projectTypeDefaults, type ProjectType } from '@/lib/project-types'
import { cn } from '@/lib/utils'
import {
Activity,ArrowRight,ArrowUpRight,Check,Copy,Database,GitBranch,
Globe2,Layers,
Play,RefreshCw,Rocket,RotateCw,Square,Terminal,Trash2,
Zap
} from 'lucide-react'
import Link from 'next/link'
import { useParams, useRouter, useSearchParams } from 'next/navigation'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'

interface Project {
  setup_required?: boolean
  id: string
  name: string
  slug: string
  repo_url: string | null
  default_branch: string
  project_type: ProjectType
  root_path: string
  pm2_name: string
  install_cmd?: string | null
  build_cmd?: string | null
  deploy_script?: string | null
  start_cmd?: string | null
  pre_deploy_cmd?: string | null
  post_deploy_cmd?: string | null
  runtime_versions: { node?: string; php?: string; go?: string }
  auto_deploy: boolean
  github_connection_id: string | null
  github_connection_name: string | null
  github_account_login: string | null
  port: number | null
  url: string | null
  is_active: boolean
  environment: 'production' | 'staging'
  production_id: string | null
  staging_id: string | null
  staging_name: string | null
  production_name: string | null
}

interface GitHubConnectionOption { id: string; name: string; account_login: string }

interface Deployment {
  log?: string | null
  is_active?: boolean
  phase?: string
  security_status?: string
  user_name?: string | null
  trigger?: string | null
  id: string
  project_id: string
  status: DeployStatus
  branch: string | null
  commit_sha: string | null
  started_at: string | null
  finished_at: string | null
}

interface DataServiceSummary { id: string; database_name: string; provider: keyof typeof providerMeta; application_primary: boolean; shared_from_project_name?: string | null }
interface StackSummary { application_group_id: string | null; group_name: string | null; component_role: string; members: { id: string; environment: string }[] }
interface ToolchainRuntime { id: 'node' | 'php' | 'go'; name: string; installedVersions: string[] }

const TABS = ['overview', 'deployments', 'storage', 'domains', 'environment', 'logs', 'console', 'settings', 'setup'] as const
type Tab = typeof TABS[number]
const tabFromParam = (value: string | null): Tab => value === 'config' ? 'environment' : TABS.includes(value as Tab) ? value as Tab : 'overview'

function logClass(line: string) {
  const lower = line.toLowerCase()
  const status = Number(line.match(/\b([1-5]\d{2})\b/)?.[1] || 0)
  const http = /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/.test(line)
  if (line.startsWith('PS ')) return 'mt-2 font-medium text-white'
  if (line.startsWith('[exit]') && line.endsWith('code 0')) return 'text-emerald-400'
  if (/error|fatal|exception|elifecycle/.test(lower)) return 'font-medium text-red-300'
  if (/warn|deprecat/.test(lower)) return 'text-amber-300'
  if (status >= 500) return 'text-red-300'
  if (status >= 400) return 'text-orange-400'
  if (http && status >= 200 && status < 300) return 'text-emerald-300'
  if (http && status >= 300 && status < 400) return 'text-blue-300'
  if (/ready|started|listening|compiled/.test(lower)) return 'text-emerald-300'
  if (/\b(info|event)\b/.test(lower)) return 'text-blue-300'
  if (/debug|trace|verbose/.test(lower)) return 'text-white/35'
  return 'text-foreground/85'
}

function renderLogLines(text: string) {
  const cleaned = text
    .replace(/#<\s*CLIXML[\s\S]*?(?:<\/Objs>|$)/gi, '')
    .replace(/<Objs\s+Version="[^"]+"\s+xmlns="http:\/\/schemas\.microsoft\.com\/powershell\/2004\/04">[\s\S]*?(?:<\/Objs>|$)/gi, '')
  return cleaned.split(/\r?\n/).map((line, index) => {
    const timestamp = line.match(/^(\d{4}-\d{2}-\d{2}[\sT][\d:.,+\-Z]+\s*[|:\-]?\s*|\[[\d\s:.,/\-TZ+]+\]\s*)/)
    return (
      <div key={`${index}-${line.slice(0, 12)}`} className={logClass(line)}>
        {timestamp ? <><span className="text-white/35">{timestamp[1]}</span>{line.slice(timestamp[1].length)}</> : line || ' '}
      </div>
    )
  })
}

const repoLabel = (url: string | null | undefined) => url?.replace(/^https?:\/\/(www\.)?github\.com\//, '').replace(/\.git$/, '') || null
const commitUrl = (repo: string | null | undefined, sha: string | null) => {
  const match = repo && /github\.com[/:]([^/]+)\/([^/]+?)(?:\.git)?\/?$/.exec(repo)
  return match && sha ? `https://github.com/${match[1]}/${match[2]}/commit/${sha}` : null
}

export default function SitePage() {
  const params = useParams()
  const siteId = Array.isArray(params.id) ? params.id[0] : params.id
  return <ApplicationWorkspace key={siteId} siteId={siteId || ''} />
}

function ApplicationWorkspace({ siteId }: { siteId: string }) {
  const { navigate } = useWorkspace()
  const { health, error: healthError } = useServerHealth()
  const router = useRouter()
  const searchParams = useSearchParams()
  const [project, setProject] = useState<Project | null>(null)
  const [userRole, setUserRole] = useState<'admin' | 'operator' | 'viewer'>('viewer')
  const [deployments, setDeployments] = useState<Deployment[]>([])
  const [productionDeployment, setProductionDeployment] = useState<Deployment | null>(null)
  const [dataServices, setDataServices] = useState<DataServiceSummary[]>([])
  const [domains, setDomains] = useState<string[]>([])
  const [stack, setStack] = useState<StackSummary | null>(null)
  const [loading, setLoading] = useState(true)
  const [activeTab, setActiveTab] = useState<Tab>('overview')
  const [deploying, setDeploying] = useState(false)
  const [preflight, setPreflight] = useState(true)
  const [healthCheck, setHealthCheck] = useState(true)
  const [promoteOpen, setPromoteOpen] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [environmentDirty,setEnvironmentDirty]=useState(false)
  const [clock, setClock] = useState(() => Date.now())
  const [savingProject, setSavingProject] = useState(false)
  const [projectSaved, setProjectSaved] = useState(false)
  const [actionBusy, setActionBusy] = useState<string | null>(null)
  const [projectForm, setProjectForm] = useState({
    name: '', projectType: 'next' as ProjectType, repoUrl: '', defaultBranch: '', rootPath: '', pm2Name: '', port: '', url: '',
    installCmd: '', buildCmd: '', deployScript: '', startCmd: '', preDeployCmd: '', postDeployCmd: '', autoDeploy: true, githubConnectionId: '',
    runtimeVersions: {} as { node?: string; php?: string; go?: string },
  })
  const [settingsBaseline, setSettingsBaseline] = useState('')
  const formSignature = JSON.stringify({ ...projectForm, autoDeploy: undefined })
  const unsavedChanges = environmentDirty || (!!settingsBaseline && formSignature !== settingsBaseline)
  const [githubConnections, setGithubConnections] = useState<GitHubConnectionOption[]>([])
  const [consoleCommands, setConsoleCommands] = useState<string[]>([])
  const [npmScripts, setNpmScripts] = useState<Record<string, string>>({})
  const [npmCommand, setNpmCommand] = useState('')
  const [npmOutput, setNpmOutput] = useState('')
  const [consoleCwd, setConsoleCwd] = useState('')
  const [consoleHistory, setConsoleHistory] = useState<string[]>([])
  const [consoleHistoryIndex, setConsoleHistoryIndex] = useState(-1)
  const [consoleCopied, setConsoleCopied] = useState(false)
  const [npmRunning, setNpmRunning] = useState(false)
  const npmAbortRef = useRef<AbortController | null>(null)
  const npmOutputRef = useRef<HTMLDivElement>(null)
  const terminalInputRef = useRef<HTMLInputElement>(null)
  const [cancellingDeploy, setCancellingDeploy] = useState<string | null>(null)
  const [rollingBack, setRollingBack] = useState<string | null>(null)
  const [toolchainRuntimes, setToolchainRuntimes] = useState<ToolchainRuntime[]>([])

  const canWrite = userRole === 'admin' || userRole === 'operator'
  const securityGate = useSecurityGate(siteId)

  useEffect(() => {
    let current = true
    void fetch('/api/auth/me').then(response => response.ok ? response.json() : null).then(body => { if (current) setUserRole(body?.user?.role || 'viewer') }).catch(() => {})
    return () => { current = false }
  }, [])

  useEffect(() => {
    const selectTab = () => setActiveTab(tabFromParam(new URLSearchParams(window.location.search).get('tab')))
    selectTab()
    window.addEventListener('popstate', selectTab)
    return () => window.removeEventListener('popstate', selectTab)
  }, [siteId, searchParams])

  const changeTab = (value: string) => {
    const tab = tabFromParam(value)
    if (tab === activeTab) return
    navigate(() => {
      setEnvironmentDirty(false)
      if (settingsBaseline) setProjectForm(current => ({ ...current, ...JSON.parse(settingsBaseline) }))
      setActiveTab(tab)
      window.history.replaceState(null, '', `?tab=${tab}`)

    })
  }

  const loadToolchainRuntimes = useCallback(async () => {
    const response = await fetch('/api/system/runtimes?toolchains=true', { cache: 'no-store' })
    if (!response.ok) return
    setToolchainRuntimes(((await response.json()).runtimes || []).filter((runtime: ToolchainRuntime) => ['node', 'php', 'go'].includes(runtime.id)))
  }, [])

  const refresh = useCallback(async () => {
    setError(null)
    try {
      const [projectRes, deploymentsRes, connectionsRes, dataServicesRes, runtimesRes, domainsRes, stackRes] = await Promise.all([
        fetch(`/api/sites/${siteId}`),
        fetch(`/api/deployments?project_id=${encodeURIComponent(siteId || '')}`, { cache: 'no-store' }),
        fetch('/api/git/connections'),
        fetch(`/api/sites/${siteId}/data-services`, { cache: 'no-store' }),
        fetch('/api/system/runtimes?toolchains=true'),
        fetch(`/api/domains?project=${siteId}`, { cache: 'no-store' }),
        fetch(`/api/sites/${siteId}/related`, { cache: 'no-store' }),
      ])
      if (!projectRes.ok) throw new Error('Failed to load application')
      if (!deploymentsRes.ok) throw new Error('Failed to load deployments')
      const projectData = await projectRes.json()
      const deploymentsData = await deploymentsRes.json()
      if (connectionsRes.ok) setGithubConnections((await connectionsRes.json()).connections || [])
      if (dataServicesRes.ok) setDataServices((await dataServicesRes.json()).services || [])
      if (runtimesRes.ok) setToolchainRuntimes(((await runtimesRes.json()).runtimes || []).filter((runtime: ToolchainRuntime) => ['node', 'php', 'go'].includes(runtime.id)))
      if (domainsRes.ok) setDomains(((await domainsRes.json()).domains || []).map((domain: { hostname: string }) => domain.hostname))
      if (stackRes.ok) setStack(await stackRes.json())
      if (projectData.environment === 'staging' && projectData.production_id) {
        const prodRes = await fetch(`/api/deployments?project_id=${projectData.production_id}&status=success&limit=1`).catch(() => null)
        const prodData = prodRes?.ok ? await prodRes.json() : []
        if (prodData.length > 0) setProductionDeployment(prodData[0])
      }
      setProject(projectData)
      setDeployments(deploymentsData.filter((item: Deployment) => item.project_id === siteId))
      const nextForm = {
        name: projectData.name || '',
        projectType: projectData.project_type || 'next',
        repoUrl: projectData.repo_url || '',
        defaultBranch: projectData.default_branch || 'main',
        rootPath: projectData.root_path || '',
        pm2Name: projectData.pm2_name || '',
        port: projectData.port ? String(projectData.port) : '',
        url: projectData.url || '',
        ...getProjectCommandOverrides(projectData),
        deployScript: projectData.deploy_script || '',
        preDeployCmd: projectData.pre_deploy_cmd || '',
        postDeployCmd: projectData.post_deploy_cmd || '',
        autoDeploy: projectData.auto_deploy !== false,
        githubConnectionId: projectData.github_connection_id || '',
        runtimeVersions: projectData.runtime_versions || {},
      }
      setProjectForm(nextForm)
      setSettingsBaseline(JSON.stringify({ ...nextForm, autoDeploy: undefined }))
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load')
    } finally {
      setLoading(false)
    }
  }, [siteId])


  useEffect(() => { if (siteId) void refresh() }, [siteId, refresh])


  const handleDeploy = async () => {
    if (!siteId) return
    setDeploying(true)
    setError(null)
    try {
      const res = await fetch(`/api/sites/${siteId}/deploy`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ preflight, healthCheck }) })
      const body = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(body.error || 'Deployment failed')
      // Follow the new release on its own pipeline page.
      if (body.deploymentId) {
        router.push(`/deployments/${body.deploymentId}`)
        return
      }
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Deployment failed')
    } finally {
      setDeploying(false)
    }
  }


  const handleSaveProject = async () => {
    if (!siteId) return
    setSavingProject(true)
    setError(null)
    try {
      const payload = {
        name: projectForm.name.trim(),
        projectType: projectForm.projectType,
        repoUrl: projectForm.repoUrl.trim() || null,
        defaultBranch: projectForm.defaultBranch.trim() || 'main',
        rootPath: projectForm.rootPath.trim(),
        pm2Name: projectForm.pm2Name.trim(),
        port: projectForm.port ? Number(projectForm.port) : null,
        url: projectForm.url.trim() || null,
        installCmd: projectForm.installCmd.trim() || null,
        buildCmd: projectForm.buildCmd.trim() || null,
        deployScript: projectForm.deployScript.trim() || null,
        startCmd: projectForm.startCmd.trim() || null,
        preDeployCmd: projectForm.preDeployCmd.trim() || null,
        postDeployCmd: projectForm.postDeployCmd.trim() || null,
        autoDeploy: projectForm.autoDeploy,
        githubConnectionId: projectForm.githubConnectionId || null,
        runtimeVersions: projectForm.runtimeVersions,
      }
      const res = await fetch(`/api/sites/${siteId}`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) })
      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body.error || 'Failed to save settings')
      }
      await refresh()
      setProjectSaved(true)
      window.setTimeout(() => setProjectSaved(false), 2500)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings')
    } finally {
      setSavingProject(false)
    }
  }

  // Keep the history moving while a release is in flight.
  const deploymentInFlight = deployments.some(d => d.status === 'running' || d.status === 'queued')
  useEffect(() => {
    if (!siteId || !deploymentInFlight) return
    const timer = window.setInterval(async () => {
      if (document.hidden) return
      const response = await fetch(`/api/deployments?project_id=${encodeURIComponent(siteId)}`, { cache: 'no-store' }).catch(() => null)
      if (response?.ok) setDeployments(await response.json())
      setClock(Date.now())
    }, 3000)
    return () => window.clearInterval(timer)
  }, [siteId, deploymentInFlight])

  const handleServiceAction = async (action: 'start' | 'stop' | 'restart') => {
    if (!siteId) return
    if (action === 'stop' && !window.confirm(`Stop ${project?.name}? Visitors will not be able to reach it until you start it again.`)) return
    setActionBusy(action)
    setError(null)
    try {
      const res = await fetch(`/api/services/${siteId}/${action}`, { method: 'POST' })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(data.error || `Failed to ${action} the application`)
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action}`)
    } finally {
      setActionBusy(null)
    }
  }


  const loadNpmScripts = useCallback(async () => {
    if (!siteId) return
    try {
      const res = await fetch(`/api/sites/${siteId}/console`)
      if (res.ok) {
        const data = await res.json()
        setNpmScripts(data.scripts || {})
        setConsoleCommands(data.commands || [])
        setConsoleCwd(current => current || data.root || '')
        setNpmOutput(current => current || `Windows PowerShell\nSynergy project session\nRuntime: ${Object.entries(data.runtimeVersions || {}).map(([name, version]) => `${name} ${version}`).join(', ') || 'host defaults'}\n`)
        try {
          const saved = JSON.parse(localStorage.getItem(`manager-console-history:${siteId}`) || '[]')
          if (Array.isArray(saved)) setConsoleHistory(saved.filter((entry): entry is string => typeof entry === 'string').slice(-100))
        } catch { /* Ignore malformed browser history. */ }
      }
    } catch { /* the console stays usable without suggestions */ }
  }, [siteId])

  const runNpmCommand = async (command: string) => {
    if (!siteId || npmRunning) return
    const trimmed = command.trim()
    if (!trimmed) return
    if (/^(cls|clear)$/i.test(trimmed)) {
      setNpmOutput('')
      setNpmCommand('')
      setConsoleHistory(previous => previous[previous.length - 1] === trimmed ? previous : [...previous, trimmed].slice(-100))
      setConsoleHistoryIndex(-1)
      requestAnimationFrame(() => terminalInputRef.current?.focus())
      return
    }
    const cwd = consoleCwd || project?.root_path || ''
    const prompt = `PS ${cwd}> ${trimmed}\n`
    setConsoleHistory(previous => previous[previous.length - 1] === trimmed ? previous : [...previous, trimmed].slice(-100))
    setConsoleHistoryIndex(-1)
    setNpmCommand('')
    if (/^(history|get-history)$/i.test(trimmed)) {
      const displayedHistory = consoleHistory[consoleHistory.length - 1] === trimmed ? consoleHistory : [...consoleHistory, trimmed]
      setNpmOutput(previous => `${previous}${previous && !previous.endsWith('\n') ? '\n' : ''}${prompt}${displayedHistory.map((entry, index) => `${String(index + 1).padStart(4)}  ${entry}`).join('\n')}\n`)
      requestAnimationFrame(() => terminalInputRef.current?.focus())
      return
    }
    if (/^(pwd|get-location)$/i.test(trimmed)) {
      setNpmOutput(previous => `${previous}${previous && !previous.endsWith('\n') ? '\n' : ''}${prompt}\nPath\n----\n${cwd}\n`)
      requestAnimationFrame(() => terminalInputRef.current?.focus())
      return
    }
    setNpmRunning(true)
    setError(null)
    setNpmOutput(previous => `${previous}${previous && !previous.endsWith('\n') ? '\n' : ''}${prompt}`)
    const controller = new AbortController()
    npmAbortRef.current = controller
    try {
      const res = await fetch(`/api/sites/${siteId}/console`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ command: trimmed, cwd }), signal: controller.signal })
      if (!res.ok || !res.body) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body.error || 'Failed to run command')
      }
      const nextCwd = res.headers.get('X-Console-Cwd')
      if (nextCwd) setConsoleCwd(decodeURIComponent(nextCwd))
      const reader = res.body.getReader()
      const decoder = new TextDecoder()
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        const chunk = decoder.decode(value, { stream: true })
        setNpmOutput(prev => (prev + chunk).slice(-500000))
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === 'AbortError') setNpmOutput(prev => prev + '\n[stopped] Command aborted by user\n')
      else setError(err instanceof Error ? err.message : 'Failed to run command')
    } finally {
      setNpmRunning(false)
      npmAbortRef.current = null
      requestAnimationFrame(() => terminalInputRef.current?.focus())
    }
  }

  useEffect(() => { if (activeTab === 'console') void loadNpmScripts() }, [activeTab, loadNpmScripts])
  useEffect(() => {
    if (siteId && consoleHistory.length) localStorage.setItem(`manager-console-history:${siteId}`, JSON.stringify(consoleHistory))
  }, [consoleHistory, siteId])
  useEffect(() => () => npmAbortRef.current?.abort(), [])
  useEffect(() => { if (npmOutputRef.current) npmOutputRef.current.scrollTop = npmOutputRef.current.scrollHeight }, [npmOutput, npmRunning])

  const stopNpmCommand = () => npmAbortRef.current?.abort()

  const completeConsoleCommand = async () => {
    try {
      const res = await fetch(`/api/sites/${siteId}/console?cwd=${encodeURIComponent(consoleCwd || project?.root_path || '')}`)
      if (!res.ok) return
      const data = await res.json()
      const completion=completeCommand(npmCommand,data.entries||[],data.commands||[],true)
      if(completion.command!==npmCommand)setNpmCommand(completion.command)
      else if(completion.matches.length>1)setNpmOutput(previous=>`${previous}${previous&&!previous.endsWith('\n')?'\n':''}${completion.matches.join('    ')}\n`)
    } catch { /* Tab completion is best effort. */ }
  }

  const handleCancelDeployment = async (deploymentId: string) => {
    setCancellingDeploy(deploymentId)
    setError(null)
    try {
      const res = await fetch(`/api/deployments/${deploymentId}/cancel`, { method: 'POST' })
      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(body.error || 'Failed to cancel deployment')
      }
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to cancel deployment')
    } finally {
      setCancellingDeploy(null)
    }
  }

  const handleRollback = async (deployment: Deployment) => {
    if (!deployment.commit_sha) return
    const short = deployment.commit_sha.slice(0, 7)
    if (!window.confirm(`Roll back to commit ${short}? Synergy rebuilds that exact version and swaps it in once it passes its checks.`)) return
    setRollingBack(deployment.id)
    setError(null)
    try {
      const res = await fetch(`/api/deployments/${deployment.id}/rollback`, { method: 'POST' })
      const body = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(body.error || 'Rollback failed')
      if (body.deploymentId) {
        router.push(`/deployments/${body.deploymentId}`)
        return
      }
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rollback failed')
    } finally {
      setRollingBack(null)
    }
  }

  const live = useMemo(() => deployments.find(d => d.is_active) || deployments.find(d => d.status === 'success'), [deployments])
  const latest = deployments[0]

  if (loading) {
    return (
      <AppShell title="Loading application…" back={{ href: '/projects?view=apps', label: 'Projects' }}>
        <div className="space-y-4">
          <div className="h-72 animate-pulse rounded-xl border border-border bg-card" />
          <div className="h-48 animate-pulse rounded-xl border border-border bg-card" />
        </div>
      </AppShell>
    )
  }

  if (!project) {
    return (
      <AppShell title="Application not found" back={{ href: '/projects?view=apps', label: 'Projects' }}>
        <div className="rounded-xl border border-dashed border-border py-16 text-center text-sm text-muted-foreground">{error || 'This application does not exist or was removed.'}</div>
      </AppShell>
    )
  }

  const hasRunningDeploy = deployments.some(d => d.status === 'running')
  const readiness = applicationState(healthError ? null : health, project.pm2_name)
  const processOnline = !healthError && !health?.stale && health?.snapshot?.apps.find(a => a.name === project.pm2_name)?.status === 'online'
  const visibleToolchains = toolchainRuntimes.filter(runtime =>
    runtime.id === 'node' ? ['next', 'node', 'angular', 'laravel'].includes(projectForm.projectType)
      : runtime.id === 'php' ? projectForm.projectType === 'laravel'
      : runtime.id === 'go' && projectForm.projectType === 'go')
  const primaryUrl = project.url ? (project.url.startsWith('http') ? project.url : `https://${project.url}`) : domains[0] ? `https://${domains[0]}` : null
  const address = primaryUrl?.replace(/^https?:\/\//, '') || (project.port ? `localhost:${project.port}` : null)
  // A URL set by hand in Settings counts as a public address even without a managed domain record.
  const publicHosts = domains.length ? domains : primaryUrl ? [primaryUrl.replace(/^https?:\/\//, '').replace(/\/.*$/, '')] : []
  const mainDatabase = dataServices.find(service => service.application_primary) || dataServices[0]
  const inStack = !!stack?.application_group_id
  const stackSiblings = (stack?.members || []).filter(member => member.environment === project.environment && member.id !== project.id).length
  const browserApp = project.project_type === 'angular'
  const showSetupTab = project.setup_required || activeTab === 'setup'
  const sameAsProduction = !!deployments[0]?.commit_sha && deployments[0].commit_sha === productionDeployment?.commit_sha
  const inputClass = 'control-input'

  const runtimeSwitch = <RuntimeView active={activeTab} onChange={changeTab}/>

  const tabs = <ApplicationTabs showSetupTab={!!showSetupTab} activeTab={activeTab} />

  return (
    <Tabs value={activeTab} onValueChange={changeTab}>
      <AppShell
        title={project.name}
        unsavedChanges={unsavedChanges}
        workspace={{ environment: project.environment, project: inStack ? { name: stack!.group_name || 'Project', href: `/projects/${stack!.application_group_id}` } : undefined }}
        back={inStack ? { href: `/projects/${stack!.application_group_id}`, label: stack!.group_name || 'Project' } : { href: '/projects', label: 'Projects' }}
        subtitle={<span className="flex flex-wrap items-center gap-2">
          <EnvironmentBadge environment={project.environment} />
          {inStack && <Link href={`/projects/${stack!.application_group_id}`} className="flex items-center gap-1 rounded-full border border-syn-violet/30 bg-syn-violet/10 px-2 py-px text-[11px] text-violet-200 hover:bg-syn-violet/20"><Layers className="h-3 w-3" />{roleLabels[stack!.component_role]} · {stack!.group_name}</Link>}
          {repoLabel(project.repo_url) && <span className="truncate font-mono text-xs">{repoLabel(project.repo_url)}</span>}
        </span>}
        tabs={tabs}
        actions={<>
          {canWrite && !project.setup_required && <AutoDeployControl appId={project.id} name={project.name} branch={project.default_branch} enabled={project.auto_deploy} label="Auto-deploy" onChanged={enabled=>{setProject(current=>current&&({...current,auto_deploy:enabled}));setProjectForm(current=>({...current,autoDeploy:enabled}))}}/>}
          {primaryUrl && <Button asChild variant="outline" size="sm"><a href={primaryUrl} target="_blank" rel="noreferrer">Visit<ArrowUpRight className="ml-1.5 h-3.5 w-3.5" /></a></Button>}
          {project.environment === 'staging' && project.production_id && (
            <Button variant="outline" size="sm" onClick={() => setPromoteOpen(true)} disabled={!canWrite || sameAsProduction} title={sameAsProduction ? 'Production already runs this commit' : 'Review what would be released, then promote it'}>
              <ArrowUpRight className="mr-1.5 h-3.5 w-3.5" />Promote to production
            </Button>
          )}
          {canWrite && <label className="flex items-center gap-2 text-xs text-muted-foreground" title="Check the candidate before activation. When disabled, final health checking and rollback still apply.">
            <input type="checkbox" checked={healthCheck && preflight} onChange={event => setPreflight(event.target.checked)} disabled={deploying || hasRunningDeploy || !healthCheck} />
            Candidate preflight
          </label>}
          {canWrite && <label className="flex items-center gap-2 text-xs text-muted-foreground" title="When disabled, deploy without verifying HTTP readiness. The app may return errors until its database and other settings are configured.">
            <input type="checkbox" checked={healthCheck} onChange={event => setHealthCheck(event.target.checked)} disabled={deploying || hasRunningDeploy} />
            HTTP health checks
          </label>}
          <Button size="sm" onClick={() => void handleDeploy()} disabled={!canWrite || deploying || hasRunningDeploy || project.setup_required} title={project.setup_required ? 'Finish setup first' : undefined}>
            {hasRunningDeploy ? <><RefreshCw className="mr-1.5 h-3.5 w-3.5 animate-spin" />Deploying…</> : <><Rocket className="mr-1.5 h-3.5 w-3.5" />Deploy</>}
          </Button>
        </>}
      >
        {error && <div role="alert" className="notice-error">{error}</div>}
        {!healthCheck && <div className="notice-error" role="status">HTTP readiness will not be checked for the next deployment. Application errors such as missing database configuration will not trigger automatic rollback.</div>}
        <SecurityGateBanner projectId={project.id} gate={securityGate.gate} canWrite={canWrite} onChanged={securityGate.setGate} />
        {project.environment === 'staging' && <StagingAsleepBanner projectId={project.id} canWrite={canWrite} />}

        <TabsContent value="setup" className="mt-0">
          <ProjectSetup key={project.id} projectId={project.id} onChanged={() => void refresh()} onDeploy={() => void handleDeploy()} deploying={deploying || hasRunningDeploy} />
        </TabsContent>

        <TabsContent value="overview" className="mt-0 space-y-6">
          {project.setup_required ? (
            <div className="relative overflow-hidden rounded-xl border border-border bg-well p-8">
              <div className="syn-canvas pointer-events-none absolute inset-0 opacity-70" aria-hidden="true" />
              <div className="pointer-events-none absolute -left-24 -top-24 h-72 w-72 rounded-full bg-syn-violet/15 blur-3xl" aria-hidden="true" />
              <div className="relative flex flex-wrap items-center justify-between gap-6">
                <div className="flex items-center gap-4">
                  <FrameworkAvatar type={project.project_type} size="lg" />
                  <div><p className="text-xl font-semibold tracking-tight">Finish setting up {project.name}</p><p className="mt-1 text-sm text-muted-foreground">A few more steps (database, environment and domain), then your first deployment.</p></div>
                </div>
                <Button onClick={() => changeTab('setup')}>Continue setup<ArrowRight className="ml-1.5 h-4 w-4" /></Button>
              </div>
            </div>
          ) : (
            <ApplicationRelease project={project} live={live || null} primaryUrl={primaryUrl} address={address} hasRunningDeploy={hasRunningDeploy} clock={clock} changeTab={changeTab}
              statusLabel={hasRunningDeploy ? 'Deploying…' : !live ? 'Not deployed yet' : applicationHealthLabels[readiness]}
              statusHint={hasRunningDeploy ? 'The current release keeps serving until the new one passes its checks.' : !live ? 'Deploy to put the first release live.' : readiness === 'ready' ? `Local readiness passed. Released ${relativeTime(live.finished_at, clock)}.` : readiness === 'degraded' ? 'The process is running, but its readiness check is failing.' : readiness === 'unknown' ? 'A fresh readiness result is unavailable. Inspect Health & alerts.' : 'The latest process observation is ' + readiness + '.'} />
          )}

          <Section title="At a glance" description="How this application is running, in plain language.">
            <div className="divide-y divide-border">
              <StatusLine tone={readiness === 'ready' ? 'ok' : readiness === 'degraded' || readiness === 'offline' ? 'warn' : 'off'} icon={<Activity className="h-3.5 w-3.5" />}
                action={canWrite && live && readiness !== 'unknown' ? (processOnline
                  ? <Button variant="ghost" size="sm" onClick={() => void handleServiceAction('restart')} disabled={actionBusy !== null}><RotateCw className={cn('mr-1.5 h-3.5 w-3.5', actionBusy === 'restart' && 'animate-spin')} />Restart</Button>
                  : <Button variant="outline" size="sm" onClick={() => void handleServiceAction('start')} disabled={actionBusy !== null}><Play className="mr-1.5 h-3.5 w-3.5" />Start</Button>) : undefined}>
                <span className="font-medium">{applicationHealthLabels[readiness]}</span><span className="text-muted-foreground"> — port {project.port ?? '—'}, process <span className="font-mono">{project.pm2_name}</span>{health?.checkedAt ? `, checked ${relativeTime(health.checkedAt, clock)}` : ''}</span>
              </StatusLine>
              <StatusLine tone={publicHosts.length ? 'ok' : 'warn'} icon={<Globe2 className="h-3.5 w-3.5" />}
                action={<Button variant="ghost" size="sm" onClick={() => changeTab('domains')}>{publicHosts.length ? 'Manage' : 'Add domain'}</Button>}>
                {publicHosts.length ? <><span className="font-medium">Public at </span><a href={`https://${publicHosts[0]}`} target="_blank" rel="noreferrer" className="hover:underline">{publicHosts[0]}</a>{publicHosts.length > 1 && <span className="text-muted-foreground"> and {publicHosts.length - 1} more</span>}</> : <><span className="font-medium">No public domain</span><span className="text-muted-foreground"> — only reachable from the server{project.port ? ` at localhost:${project.port}` : ''}</span></>}
              </StatusLine>
              <StatusLine tone={browserApp ? 'info' : mainDatabase ? 'ok' : 'off'} icon={<Database className="h-3.5 w-3.5" />}
                action={!browserApp ? <Button variant="ghost" size="sm" onClick={() => changeTab('storage')}>{mainDatabase ? 'Manage' : 'Add database'}</Button> : undefined}>
                {browserApp ? <><span className="font-medium">Browser app</span><span className="text-muted-foreground"> — gets its data from a backend API</span></>
                  : mainDatabase ? <><span className="font-medium">Stores data in </span><span className="font-mono">{mainDatabase.database_name}</span><span className="text-muted-foreground"> ({providerMeta[mainDatabase.provider]?.label}{mainDatabase.shared_from_project_name ? `, shared from ${mainDatabase.shared_from_project_name}` : ''}){dataServices.length > 1 ? ` and ${dataServices.length - 1} more` : ''}</span></>
                  : <><span className="font-medium">No database</span><span className="text-muted-foreground"> connected</span></>}
              </StatusLine>
              <StatusLine tone={project.auto_deploy ? 'ok' : 'off'} icon={<Zap className="h-3.5 w-3.5" />}
                action={canWrite ? <AutoDeployControl appId={project.id} name={project.name} branch={project.default_branch} enabled={project.auto_deploy} disabled={project.setup_required} variant="switch" label="Automatic deployments" onChanged={enabled=>{setProject(current=>current&&({...current,auto_deploy:enabled}));setProjectForm(current=>({...current,autoDeploy:enabled}))}}/> : undefined}>
                {project.auto_deploy ? <><span className="font-medium">Deploys automatically</span><span className="text-muted-foreground"> when you push to <span className="font-mono">{project.default_branch}</span></span></> : <><span className="font-medium">Manual deploys only</span><span className="text-muted-foreground"> — pushes to <span className="font-mono">{project.default_branch}</span> are ignored</span></>}
              </StatusLine>
              <StatusLine tone={inStack ? 'info' : 'off'} icon={<Layers className="h-3.5 w-3.5" />}>
                {inStack ? <><span className="font-medium">{roleLabels[stack!.component_role]}</span><span className="text-muted-foreground"> of the {stack!.group_name} project, with {stackSiblings} other {stackSiblings === 1 ? 'app' : 'apps'}</span></> : <><span className="font-medium">Standalone</span><span className="text-muted-foreground"> — the only app in its project</span></>}
              </StatusLine>
              {latest && (
                <StatusLine tone={latest.status === 'failed' ? 'warn' : latest.status === 'success' ? 'ok' : 'info'} icon={<Rocket className="h-3.5 w-3.5" />}
                  action={<Button asChild variant="ghost" size="sm"><Link href={`/deployments/${latest.id}`}>View</Link></Button>}>
                  <span className="font-medium">Last deployment {latest.status === 'success' ? 'succeeded' : latest.status === 'failed' ? 'failed' : latest.status === 'running' ? 'is running' : 'is queued'}</span>
                  <span className="text-muted-foreground"> {relativeTime(latest.started_at, clock)}{latest.status === 'failed' && live ? ' — the previous release is still live' : ''}</span>
                </StatusLine>
              )}
            </div>
          </Section>

          <StackPanel key={project.id} projectId={project.id} environment={project.environment} />

          <Section title="Everything for this app" description="Each part of this app has its own tab. Here is what each one is for, in plain words.">
            <AppToolGrid appId={project.id} onSelect={tab => changeTab(tab)} />
            {(project.staging_id || project.production_id) && (
              <div className="mt-4 flex flex-wrap gap-2 border-t border-border pt-4">
                {project.staging_id && <Button asChild variant="outline" size="sm"><Link href={`/sites/${project.staging_id}`}><GitBranch className="mr-1.5 h-3.5 w-3.5" />Open the staging version<ArrowRight className="ml-1.5 h-3.5 w-3.5" /></Link></Button>}
                {project.production_id && <Button asChild variant="outline" size="sm"><Link href={`/sites/${project.production_id}`}><Rocket className="mr-1.5 h-3.5 w-3.5" />Open the production version<ArrowRight className="ml-1.5 h-3.5 w-3.5" /></Link></Button>}
              </div>
            )}
          </Section>
        </TabsContent>

        <TabsContent value="deployments" className="mt-0 space-y-4">
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            {deployments.length === 0 ? (
              <div className="px-6 py-14 text-center">
                <Rocket className="mx-auto mb-3 h-6 w-6 text-muted-foreground" />
                <p className="text-sm font-medium">No deployments yet</p>
                <p className="mt-1 text-xs text-muted-foreground">{project.setup_required ? 'Finish setup, then deploy to create the first release.' : 'Deploy to create the first release.'}</p>
              </div>
            ) : (
              <div className="divide-y divide-border">
                {deployments.map(d => (
                  <DeploymentRow key={d.id} deployment={{ ...d, project_name: project.name }} now={clock} showProject={false}
                    actions={<>
                      {d.status === 'success' && !d.is_active && d.commit_sha && !hasRunningDeploy && canWrite && (
                        <Button variant="outline" size="sm" className="h-7 px-2 text-xs" onClick={() => void handleRollback(d)} disabled={rollingBack !== null}>{rollingBack === d.id ? 'Rolling back…' : 'Roll back'}</Button>
                      )}
                      {d.status === 'running' && canWrite && (
                        <Button variant="outline" size="sm" className="h-7 px-2 text-xs text-red-300" onClick={() => void handleCancelDeployment(d.id)} disabled={cancellingDeploy === d.id}>{cancellingDeploy === d.id ? 'Cancelling…' : 'Cancel'}</Button>
                      )}
                    </>} />
                ))}
              </div>
            )}
          </div>
        </TabsContent>

        <TabsContent value="storage" className="mt-0">
          <StoragePanel projectId={project.id} projectName={project.name} projectType={project.project_type} role={userRole} onChanged={() => void refresh()} />
        </TabsContent>

        <TabsContent value="domains" className="mt-0">
          <DomainsPanel projectId={project.id} projectName={project.name} port={project.port} environment={project.environment} role={userRole} onChanged={() => void refresh()} />
        </TabsContent>

        <TabsContent value="environment" className="mt-0 space-y-4">
          <EnvironmentSettings projectId={siteId} canWrite={canWrite} browserApp={browserApp} onDirtyChange={setEnvironmentDirty}/>
          <Section title="How it's built" description="What Synergy runs on every deployment." action={<Button variant="outline" size="sm" onClick={() => changeTab('settings')}>Edit</Button>}>
            <dl className="summary-list">
              <div><dt>Framework</dt><dd>{projectTypeDefaults[project.project_type]?.label}</dd></div>
              {project.deploy_script
                ? <div><dt>Deployment script</dt><dd><pre className="max-h-48 overflow-auto whitespace-pre-wrap font-mono text-xs leading-5">{project.deploy_script}</pre></dd></div>
                : <>
                  <div><dt>Install</dt><dd className="font-mono text-xs">{project.install_cmd ?? projectTypeDefaults[project.project_type]?.installCmd ?? 'Automatic from the lockfile'}</dd></div>
                  <div><dt>Build</dt><dd className="font-mono text-xs">{project.build_cmd ?? projectTypeDefaults[project.project_type]?.buildCmd ?? 'None'}</dd></div>
                </>}
              <div><dt>Start</dt><dd className="font-mono text-xs">{project.start_cmd ?? projectTypeDefaults[project.project_type]?.startCmd ?? 'Synergy static server'}</dd></div>
            </dl>
          </Section>
        </TabsContent>

        <TabsContent value="logs" className="mt-0">{runtimeSwitch}<RuntimeLogs projectId={project.id} canWrite={canWrite}/></TabsContent>

        <TabsContent value="console" className="mt-0 space-y-4">
          {runtimeSwitch}
          <Section title="Console" description={<>A terminal for one-off commands, such as running database migrations or an npm script. It opens inside <span className="break-all font-mono text-xs">{project.root_path}</span> with this app&apos;s runtime versions and environment.</>}>
            <ConsoleCommands commands={consoleCommands} scripts={npmScripts} disabled={npmRunning||userRole!=='admin'} onRun={cmd=>{setNpmCommand(cmd);void runNpmCommand(cmd)}}/>
            <ConsoleTerminal title={`PowerShell · ${project.name}`} cwd={consoleCwd || project.root_path} command={npmCommand} onCommand={setNpmCommand} output={npmOutput ? renderLogLines(npmOutput) : null} outputText={npmOutput} running={npmRunning} disabled={userRole!=='admin'} onRun={()=>void runNpmCommand(npmCommand)} onStop={stopNpmCommand} onClear={()=>setNpmOutput('')} onComplete={()=>void completeConsoleCommand()} inputRef={terminalInputRef} outputRef={npmOutputRef} onHistory={direction=>{const index=direction==='up'?Math.min(consoleHistory.length-1,consoleHistoryIndex+1):Math.max(-1,consoleHistoryIndex-1);setConsoleHistoryIndex(index);setNpmCommand(index>=0?consoleHistory[consoleHistory.length-1-index]:'')}}/>

          </Section>
        </TabsContent>

        <TabsContent value="settings" className="mt-0 space-y-6">
          <ApplicationHealth id={project.id} canWrite={canWrite} />

          <Section title="General" description="Name, framework and where the code comes from."
            footer={<><span>Changes apply on the next deployment.</span><Button size="sm" onClick={() => void handleSaveProject()} disabled={savingProject || !canWrite}>{projectSaved ? <><Check className="mr-1.5 h-3.5 w-3.5" />Saved</> : savingProject ? 'Saving…' : 'Save'}</Button></>}>
            <div className="grid gap-4 md:grid-cols-2">
              <label className="field-label">Application name<input className={inputClass} value={projectForm.name} onChange={e => setProjectForm({ ...projectForm, name: e.target.value })} /></label>
              <label className="field-label">Framework<select className={inputClass} value={projectForm.projectType} onChange={e => {
                const projectType = e.target.value as ProjectType
                const defaults = projectTypeDefaults[projectType]
                setProjectForm({ ...projectForm, projectType, installCmd: defaults.installCmd ?? '', buildCmd: defaults.buildCmd ?? '', startCmd: defaults.startCmd ?? '' })
              }}>{Object.entries(projectTypeDefaults).map(([value, item]) => <option key={value} value={value}>{item.label}</option>)}</select></label>
              <label className="field-label">Repository<input className={cn(inputClass, 'font-mono text-xs')} value={projectForm.repoUrl} onChange={e => setProjectForm({ ...projectForm, repoUrl: e.target.value })} placeholder="https://github.com/org/repo" /></label>
              <label className="field-label">Branch<input className={cn(inputClass, 'font-mono')} value={projectForm.defaultBranch} onChange={e => setProjectForm({ ...projectForm, defaultBranch: e.target.value })} placeholder="main" /></label>
              <label className="field-label md:col-span-2">Git connection<select className={inputClass} value={projectForm.githubConnectionId} onChange={e => setProjectForm({ ...projectForm, githubConnectionId: e.target.value })}>
                <option value="">Legacy default connection</option>
                {githubConnections.map(connection => <option key={connection.id} value={connection.id}>{connection.name} (@{connection.account_login})</option>)}
              </select></label>
            </div>
          </Section>

          {project.environment === 'staging' && <Section id="sleep" title="Sleep when idle" description="Stop this staging app when nobody has used it for a while, to give its memory back to the server.">
            <StagingSleepSetting projectId={project.id} canWrite={canWrite} />
          </Section>}

          <Section id="memory" title="Memory" description="How much memory this app uses, and a limit so a leak cannot starve the whole server.">
            <MemorySetting projectId={project.id} canWrite={canWrite} />
          </Section>

          <Section title="Security gate" description="Stops a release that would put packages with serious known vulnerabilities online.">
            <SecurityGateSetting loadError={securityGate.loadError} onRetry={securityGate.reload} projectId={project.id} appName={project.name} gate={securityGate.gate} canTurnOff={securityGate.canTurnOff} canWrite={canWrite} onChanged={securityGate.setGate} />
          </Section>

          <GitAutomation projectId={project.id} branch={project.default_branch} autoDeploy={project.auto_deploy} productionId={project.production_id} canWrite={userRole==='admin'} onChanged={()=>void refresh()}/>

          <Section title="Build & runtime" description="Override how the app is built and started. Leave fields empty to use the framework defaults."
            footer={<><span>Commands run from the app directory and stop at the first failure. <code className="font-mono text-xs">$BRANCH</code> is the deployed branch.</span><Button size="sm" onClick={() => void handleSaveProject()} disabled={savingProject || !canWrite}>{savingProject ? 'Saving…' : 'Save'}</Button></>}>
            <div className="space-y-4">
              <DeploymentScript value={projectForm.deployScript} disabled={!canWrite} onChange={deployScript=>setProjectForm({...projectForm,deployScript})}/>
              <DeploymentHooks before={projectForm.preDeployCmd} after={projectForm.postDeployCmd} disabled={!canWrite} onChange={values=>setProjectForm(current=>({...current,...(values.before!==undefined?{preDeployCmd:values.before}:{}),...(values.after!==undefined?{postDeployCmd:values.after}:{})}))}/>
              <label className="field-label">Start command<input className={cn(inputClass, 'font-mono')} value={projectForm.startCmd} onChange={e => setProjectForm({ ...projectForm, startCmd: e.target.value })} placeholder={projectTypeDefaults[projectForm.projectType].startCmd ?? 'Synergy static server'} /></label>
              {visibleToolchains.length > 0 && <>
                <div className="grid gap-3 md:grid-cols-2">
                  {visibleToolchains.map(runtime => <label key={runtime.id} className="field-label">{runtime.name} version<select className={inputClass} value={projectForm.runtimeVersions[runtime.id] || ''} onChange={e => setProjectForm({ ...projectForm, runtimeVersions: { ...projectForm.runtimeVersions, [runtime.id]: e.target.value || undefined } })}><option value="">Server default</option>{runtime.installedVersions.map(version => <option key={version} value={version}>{version}</option>)}</select></label>)}
                </div>
                <details className="rounded-lg border border-border">
                  <summary className="cursor-pointer select-none px-4 py-2.5 text-xs text-muted-foreground hover:text-foreground">Install another runtime version</summary>
                  <div className="border-t border-border p-4"><RuntimeManager isAdmin={userRole === 'admin'} runtimeIds={visibleToolchains.map(runtime => runtime.id)} onChanged={loadToolchainRuntimes} /></div>
                </details>
              </>}
            </div>
          </Section>

          <Section title="Server" description="Where the app lives on this machine. Change these only if you know you need to."
            footer={<><span>Changing the port updates its domains at the next deployment.</span><Button size="sm" onClick={() => void handleSaveProject()} disabled={savingProject || !canWrite}>{savingProject ? 'Saving…' : 'Save'}</Button></>}>
            <div className="grid gap-4 md:grid-cols-2">
              <label className="field-label">Directory<input className={cn(inputClass, 'font-mono text-xs')} value={projectForm.rootPath} onChange={e => setProjectForm({ ...projectForm, rootPath: e.target.value })} /></label>
              <label className="field-label">Process name<input className={cn(inputClass, 'font-mono')} value={projectForm.pm2Name} onChange={e => setProjectForm({ ...projectForm, pm2Name: e.target.value })} /></label>
              <label className="field-label">Port<input className={cn(inputClass, 'font-mono')} type="number" value={projectForm.port} onChange={e => setProjectForm({ ...projectForm, port: e.target.value })} /></label>
              <label className="field-label">Public URL<input className={inputClass} value={projectForm.url} onChange={e => setProjectForm({ ...projectForm, url: e.target.value })} placeholder="Set by the primary domain" /></label>
            </div>
            {project.is_active && <div className="mt-4 border-t border-border pt-4"><ApplicationProcess appId={project.id} name={project.name} canWrite={canWrite} onChanged={()=>void refresh()}/></div>}
          </Section>

          {showSetupTab ? null : <Section title="Setup wizard" description="Walk through source, build, database, environment and domain again." action={<Button variant="outline" size="sm" onClick={() => changeTab('setup')}>Open setup</Button>} />}

          {userRole === 'admin' && <ApplicationRemoval appId={project.id} name={project.name} onRemoved={()=>router.push('/projects?view=apps')}/>}
        </TabsContent>
      </AppShell>
      {project.environment === 'staging' && project.production_id && <PromoteSheet stagingId={project.id} open={promoteOpen} onOpenChange={setPromoteOpen} onStarted={deploymentId => { setPromoteOpen(false); router.push(`/deployments/${deploymentId}`) }} />}
    </Tabs>
  )
}
