import { parse } from 'dotenv'
import { readFile, realpath } from 'node:fs/promises'
import path from 'node:path'

export function validateConsoleCommand(value: unknown): string | null {
  if (typeof value !== 'string' || !value.trim()) return 'Enter a command'
  if (value.length > 8000) return 'Command must be at most 8,000 characters'
  // The console intentionally exposes the host shell to operators. Keep each
  // request on one command line so streaming, cancellation and audit admission
  // remain bounded; shell composition on that line is supported.
  if (/[\r\n\x00]/.test(value)) return 'Run one command line at a time'
  return null
}

export function prepareConsoleCommand(command: string) {
  const first = command.trim().split(/\s+/)[0]
  const usesPowerShell = /^[A-Z][a-zA-Z]+-[A-Z][a-zA-Z]+$/.test(first)
    || /\$(?:env:|[A-Za-z_])|@\{|\|\s*(?:Where|Select|ForEach|Sort|Group|Measure|Format)-/i.test(command)
    || /^(?:ls|cat)\b/i.test(command.trim())
  if (!usesPowerShell) return command
  const script = `$ProgressPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); ${command}`
  const encoded = Buffer.from(script, 'utf16le').toString('base64')
  return `powershell.exe -NoLogo -NoProfile -NonInteractive -InputFormat Text -OutputFormat Text -EncodedCommand ${encoded}`
}

export {projectQuickCommands} from '../scripts/console-policy.cjs'

export async function resolveConsoleWorkingDirectory(root: string, requested?: unknown) {
  const projectRoot = await realpath(root)
  const raw = typeof requested === 'string' && requested.trim() ? requested.trim() : projectRoot
  const target = await realpath(path.isAbsolute(raw) ? raw : path.resolve(projectRoot, raw)).catch(() => { throw new Error('Directory does not exist') })
  const rootKey = projectRoot.toLowerCase()
  const targetKey = target.toLowerCase()
  if (targetKey !== rootKey && !targetKey.startsWith(rootKey + path.sep.toLowerCase())) throw new Error('Console directory must stay inside the application root')
  return target
}

/** Production adds the files Next.js and Vite load in production, in their precedence order (later wins). */
export async function readProjectEnvironment(root: string, type: string, mode: 'development' | 'production' = 'development') {
  const { env, unreadable } = await readProjectEnvironmentFiles(root, type, mode)
  if (unreadable.length) throw unreadable[0].error
  return env
}

/** Like readProjectEnvironment, but reads every file it can and lists the ones it could not, instead of throwing. */
export async function readProjectEnvironmentFiles(root: string, type: string, mode: 'development' | 'production' = 'development') {
  const env: Record<string, string> = {}
  const unreadable: Array<{ file: string; error: unknown }> = []
  const files = type === 'laravel' ? ['.env'] : mode === 'production' ? ['.env', '.env.production', '.env.local', '.env.production.local'] : ['.env', '.env.local']
  for (const file of files) {
    try { Object.assign(env, parse(await readFile(path.join(root, file)))) } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') unreadable.push({ file, error })
    }
  }
  return { env, unreadable }
}
