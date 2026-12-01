'use client'

import { useEffect, useId, useRef, useState } from 'react'
import { Check, Copy, Eye, EyeOff, KeyRound, Loader2, Vault, Wand2 } from 'lucide-react'
import { cn } from '@/lib/utils'
import { generatePassword, type PasswordRule } from '@/lib/vault-policy'

// Bitwarden-style secret input: generate, fill from the vault, show and copy.
// The parent owns the value; `source` tells it whether to save to the vault on submit.

export type SecretSource = 'generated' | 'typed' | 'vault'

export interface SecretFieldProps {
  label: string
  value: string
  onChange: (value: string, source: SecretSource) => void
  /** Generation and minimum-length rule. Omit for provider-issued values such as API tokens. */
  rule?: PasswordRule
  /** Offer "Fill from vault", listing secrets under this prefix (e.g. "deployer/refund-app"). */
  vaultPrefix?: string
  /** Why a filled value is read; recorded in the audit log. */
  vaultPurpose?: string
  placeholder?: string
  disabled?: boolean
  required?: boolean
  className?: string
  /** Replaces the default "control-input" class, to match a form's own inputs. */
  inputClassName?: string
  /** Id of an element that describes the field, such as a format hint. */
  describedBy?: string
  /**
   * Multi-line values such as SSH private keys and certificates: a text area that can be filled from the
   * vault, shown, hidden and copied. Never generated (`rule` is ignored), since such keys come in pairs.
   */
  multiline?: boolean
  /** Rows for a multi-line field (default 5). */
  rows?: number
}

interface VaultStatus { enabled: boolean; ok?: boolean; canReveal?: boolean }

let statusRequest: Promise<VaultStatus> | null = null

/** Whether this Manager has a working vault. Fetched once per page load. */
export function useVaultStatus() {
  const [status, setStatus] = useState<VaultStatus | null>(null)
  useEffect(() => {
    statusRequest ??= window.fetch('/api/vault/status', { cache: 'no-store' }).then(response => response.ok ? response.json() : { enabled: false }).catch(() => ({ enabled: false }))
    let active = true
    void statusRequest.then(result => { if (active) setStatus(result) })
    return () => { active = false }
  }, [])
  return status
}

/** Saves a value as a new vault version. Throws with the server's message on failure. */
export async function saveToVault(path: string, value: string, purpose: string) {
  const response = await window.fetch('/api/vault/secrets', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path, value, purpose }) })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(body.error || 'The vault could not save this value')
  return body as { path: string; version: number }
}

export function SecretField({ label, value, onChange, rule: givenRule, vaultPrefix, vaultPurpose, placeholder, disabled, required, className, inputClassName, describedBy, multiline = false, rows = 5 }: SecretFieldProps) {
  const rule = multiline ? undefined : givenRule
  const id = useId()
  const vault = useVaultStatus()
  const [visible, setVisible] = useState(false)
  const [copied, setCopied] = useState(false)
  const [picking, setPicking] = useState(false)
  const [secrets, setSecrets] = useState<{ path: string; version: number }[] | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  // The vault lookup is async: call the onChange from the latest render, not the one captured at click
  // time, so fields the person edited meanwhile are not reset by a stale form closure in the parent.
  const latestOnChange = useRef(onChange)
  useEffect(() => { latestOnChange.current = onChange })
  const canUseVault = !!vaultPrefix && !!vault?.enabled && vault.ok !== false && vault.canReveal === true
  const tooShort = !!rule && value.length > 0 && value.length < rule.minLength

  const generate = () => { setError(''); onChange(generatePassword(rule as PasswordRule), 'generated'); setVisible(true) }

  const copy = async () => {
    try { await navigator.clipboard.writeText(value); setCopied(true); setTimeout(() => setCopied(false), 1500) } catch { setError('Copy is blocked by the browser') }
  }

  const openPicker = async () => {
    setPicking(open => !open); setError('')
    if (secrets || !vaultPrefix) return
    setLoading(true)
    try {
      const response = await window.fetch(`/api/vault/secrets?prefix=${encodeURIComponent(vaultPrefix)}`, { cache: 'no-store' })
      const body = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(body.error || 'The vault could not be listed')
      setSecrets(body.secrets || [])
    } catch (failure) { setError(failure instanceof Error ? failure.message : 'The vault could not be listed') } finally { setLoading(false) }
  }

  const fill = async (path: string) => {
    setLoading(true); setError('')
    try {
      const response = await window.fetch('/api/vault/reveal', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ path, purpose: vaultPurpose || `fill ${label}` }) })
      const body = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(body.error || 'The vault could not read this secret')
      latestOnChange.current(body.value, 'vault'); setPicking(false); setVisible(false)
    } catch (failure) { setError(failure instanceof Error ? failure.message : 'The vault could not read this secret') } finally { setLoading(false) }
  }

  const iconButton = 'inline-flex h-7 w-7 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground disabled:opacity-40'

  return (
    <div className={cn('field-label', className)}>
      <label htmlFor={id}>{label}</label>
      <div className="relative">
        {!multiline ? (
          <input id={id} className={cn(inputClassName ?? 'control-input', 'w-full pr-28 font-mono', tooShort && 'border-red-400/60')} type={visible ? 'text' : 'password'} autoComplete="new-password" autoCapitalize="none" autoCorrect="off" spellCheck={false} aria-describedby={describedBy}
            value={value} placeholder={placeholder} disabled={disabled} required={required} onChange={event => onChange(event.target.value, 'typed')} aria-invalid={tooShort || undefined} />
        ) : visible || !value ? (
          // A text area cannot mask its contents, so a filled value stays hidden behind the button below until shown.
          <textarea id={id} className={cn(inputClassName ?? 'control-input', 'w-full pr-28 font-mono')} rows={rows} autoComplete="off" autoCapitalize="none" autoCorrect="off" spellCheck={false} aria-describedby={describedBy}
            value={value} placeholder={placeholder} disabled={disabled} required={required} onChange={event => { setVisible(true); onChange(event.target.value, 'typed') }} />
        ) : (
          <button id={id} type="button" className={cn(inputClassName ?? 'control-input', 'flex w-full items-start pr-28 text-left font-mono text-muted-foreground')} style={{ minHeight: `${rows * 1.5 + 1}rem` }}
            onClick={() => setVisible(true)} disabled={disabled} aria-describedby={describedBy}>
            {`${value.trim().split('\n').length}-line value hidden. Show to view or edit.`}
          </button>
        )}
        <div className={cn('absolute right-1 flex gap-0.5', multiline ? 'top-1' : 'inset-y-0 items-center')}>
          {rule && <button type="button" className={iconButton} onClick={generate} disabled={disabled} title="Generate a strong password" aria-label={`Generate ${label}`}><Wand2 className="h-3.5 w-3.5" /></button>}
          {canUseVault && <button type="button" className={iconButton} onClick={() => void openPicker()} disabled={disabled} title="Fill from vault" aria-label={`Fill ${label} from vault`} aria-expanded={picking}><Vault className="h-3.5 w-3.5" /></button>}
          <button type="button" className={iconButton} onClick={() => setVisible(show => !show)} disabled={!value} title={visible ? 'Hide' : 'Show'} aria-label={visible ? `Hide ${label}` : `Show ${label}`}>{visible ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}</button>
          <button type="button" className={iconButton} onClick={() => void copy()} disabled={!value} title="Copy" aria-label={`Copy ${label}`}>{copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}</button>
        </div>
      </div>
      {picking && (
        <div className="mt-1 max-h-48 overflow-y-auto rounded-md border border-border bg-background text-xs" role="listbox" aria-label="Vault secrets">
          {loading && <p className="flex items-center gap-2 px-3 py-2 text-muted-foreground"><Loader2 className="h-3 w-3 animate-spin" />Loading</p>}
          {!loading && secrets?.length === 0 && <p className="px-3 py-2 text-muted-foreground">No secrets under {vaultPrefix} yet.</p>}
          {!loading && secrets?.map(secret => (
            <button key={secret.path} type="button" role="option" aria-selected={false} className="flex w-full items-center gap-2 px-3 py-1.5 text-left font-mono hover:bg-accent" onClick={() => void fill(secret.path)}>
              <KeyRound className="h-3 w-3 shrink-0 text-muted-foreground" /><span className="truncate">{secret.path}</span><span className="ml-auto text-muted-foreground">v{secret.version}</span>
            </button>
          ))}
        </div>
      )}
      {tooShort && <span className="text-xs text-red-300">At least {rule?.minLength} characters.</span>}
      {error && <span role="alert" className="text-xs text-red-300">{error}</span>}
    </div>
  )
}
