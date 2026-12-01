import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'crypto'

function encryptionKey() {
  const secret = process.env.MANAGER_ENCRYPTION_KEY || process.env.GITHUB_CONNECTIONS_ENCRYPTION_KEY || process.env.JWT_SECRET
  if (!secret) throw new Error('MANAGER_ENCRYPTION_KEY or JWT_SECRET must be configured')
  return createHash('sha256').update(`manager:secrets:${secret}`).digest()
}

export function encryptSecret(value: string) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', encryptionKey(), iv)
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()])
  return `v1:${iv.toString('base64url')}:${cipher.getAuthTag().toString('base64url')}:${encrypted.toString('base64url')}`
}

// A value copied into Synergy Vault is stored as "vault:<path>@<version>#<v1 ciphertext>": the vault
// holds the authoritative copy, and the Manager keeps an encrypted copy so every existing reader works
// unchanged and the vault never sits in the path of a running deployment's database connections.
const TAGGED = /^vault:([A-Za-z0-9/_-]+)@(\d+)#(v1:.+)$/

export interface VaultTag { path: string; version: number; ciphertext: string }

/** The vault location of a stored value, or null for a value kept only in the Manager. */
export function vaultTag(value: string | null | undefined): VaultTag | null {
  const match = value ? TAGGED.exec(value) : null
  return match ? { path: match[1], version: Number(match[2]), ciphertext: match[3] } : null
}

/**
 * The encrypted value without its vault tag. Review and verification hashes must use this: the vault
 * sync adds tags in the background, which changes the stored text but not the credential.
 */
export function untagged<T extends string | null | undefined>(value: T): T {
  return (vaultTag(value)?.ciphertext ?? value) as T
}

/** A database row with every vault-tagged column reduced to its encrypted value, for hashing. */
export function untaggedRow<T extends Record<string, unknown>>(row: T): T {
  return Object.fromEntries(Object.entries(row).map(([key, value]) => [key, typeof value === 'string' ? untagged(value) : value])) as T
}

export function tagSecret(path: string, version: number, ciphertext: string) {
  if (!/^[A-Za-z0-9/_-]+$/.test(path) || !Number.isInteger(version) || version < 1 || !ciphertext.startsWith('v1:')) throw new Error('Invalid vault tag')
  return `vault:${path}@${version}#${ciphertext}`
}

export function decryptSecret(stored: string) {
  const value = vaultTag(stored)?.ciphertext ?? stored
  const [version, ivValue, tagValue, encryptedValue] = value.split(':')
  if (version !== 'v1' || !ivValue || !tagValue || !encryptedValue) throw new Error('Unsupported secret encryption format')
  const decipher = createDecipheriv('aes-256-gcm', encryptionKey(), Buffer.from(ivValue, 'base64url'))
  decipher.setAuthTag(Buffer.from(tagValue, 'base64url'))
  return Buffer.concat([decipher.update(Buffer.from(encryptedValue, 'base64url')), decipher.final()]).toString('utf8')
}
