// Pure rules shared by the vault client, its API routes and SecretField. Browser safe and unit tested.

/** Top-level areas the Manager may write to, from the Synergy Vault spec's "Secret paths". */
export const VAULT_PREFIXES = ['deployer', 'integrations', 'servers', 'manager'] as const

const SEGMENT = /^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/

/** Validates a vault path such as deployer/refund-app/production/database and returns it normalized. */
export function vaultPath(value: unknown): string {
  const path = typeof value === 'string' ? value.trim().replace(/^\/+|\/+$/g, '') : ''
  const segments = path.split('/')
  if (segments.length < 2 || segments.length > 8 || !segments.every(segment => SEGMENT.test(segment))) {
    throw new Error('Use a vault path like deployer/<application>/<environment>/<name>, with letters, digits, - and _')
  }
  if (!(VAULT_PREFIXES as readonly string[]).includes(segments[0])) throw new Error(`Vault paths start with ${VAULT_PREFIXES.join(', ')}`)
  return segments.join('/')
}

/** Builds the conventional path for an application secret. */
export function applicationSecretPath(application: string, environment: string, name: string) {
  const slug = (value: string) => value.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 63) || 'unnamed'
  return vaultPath(['deployer', slug(application), slug(environment), slug(name)].join('/'))
}

/** An optional reason for a read or write, recorded in the vault's activity log. Blank becomes "Manager". */
export function vaultPurpose(value: unknown): string {
  const purpose = typeof value === 'string' ? value.trim().replace(/\s+/g, ' ') : ''
  if (purpose.length > 200) throw new Error('Keep the reason under 200 characters')
  return purpose || 'Manager'
}

export interface PasswordRule {
  /** Shortest value the field accepts. Generated values are at least this long. */
  minLength: number
  /** Length to generate; defaults to the larger of 24 and minLength. */
  length?: number
  /** Symbols break some connection strings and shells, so they are opt-in. */
  symbols?: boolean
}

export const MANAGER_LOGIN_RULE: PasswordRule = { minLength: 12, length: 20 }
export const DATABASE_PASSWORD_RULE: PasswordRule = { minLength: 16, length: 32 }

const LOWER = 'abcdefghijkmnopqrstuvwxyz'
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ'
const DIGITS = '23456789'
const SYMBOLS = '!#%+-=@^_~'

type RandomSource = (bytes: Uint8Array) => Uint8Array

const webRandom: RandomSource = bytes => globalThis.crypto.getRandomValues(bytes)

/** Unbiased index in [0, size) by rejection sampling. */
function pick(size: number, random: RandomSource) {
  const limit = 256 - (256 % size)
  const byte = new Uint8Array(1)
  for (;;) {
    random(byte)
    if (byte[0] < limit) return byte[0] % size
  }
}

/** Generates a password that satisfies the rule, with every character class present. Look-alike characters are left out. */
export function generatePassword(rule: PasswordRule, random: RandomSource = webRandom): string {
  const length = Math.max(rule.length ?? 24, rule.minLength, 8)
  if (length > 256) throw new Error('Generated passwords are limited to 256 characters')
  const classes = [LOWER, UPPER, DIGITS, ...(rule.symbols ? [SYMBOLS] : [])]
  const all = classes.join('')
  const characters = classes.map(set => set[pick(set.length, random)])
  while (characters.length < length) characters.push(all[pick(all.length, random)])
  for (let index = characters.length - 1; index > 0; index--) {
    const swap = pick(index + 1, random)
    ;[characters[index], characters[swap]] = [characters[swap], characters[index]]
  }
  return characters.join('')
}
