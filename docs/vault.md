# Synergy Vault

The Manager copies the credentials it creates into Synergy Vault, so staff find them there instead of sharing them.

## Setup

1. In the vault, open **People & access**, add an **Application** (for example "Synergy Deployer"), and keep the key it shows once.
2. Give it **Can edit** on the Manager's project for each of the folders it writes to: `servers`, `deployer`, `manager` and `integrations`.
3. Set these on the Manager and restart it:

| Variable | Example | Meaning |
|---|---|---|
| `VAULT_ENABLED` | `true` | Turns the vault on. Off by default. |
| `VAULT_URL` | `https://vault.example.com` | Vault address. HTTPS, except `localhost`. |
| `VAULT_API_KEY` | `svk_…` | The application key from step 1. |
| `VAULT_PROJECT` | `synergy` | The vault project the Manager writes to. |

4. As an administrator, preview the first copy with `POST /api/vault/sync` and `{"dryRun": true}`, then run it with `{"dryRun": false}`. After that, a background task copies new and changed credentials every five minutes.

## How it works

- A copied value is stored in the Manager as `vault:<path>@<version>#<encrypted value>`. `decryptSecret` reads this form, so the rest of the Manager is unchanged, and deployments keep working if the vault is briefly unreachable.
- The Manager stays in charge of these credentials: it applies password changes to the real database, and the next sync stores the new value as a new vault version. Change them in the Manager, not in the vault.
- Passwords that are still being changed (pending) are never copied.

Covered:

| Credential | Vault path | Type |
|---|---|---|
| Database passwords on managed servers | `servers/<server>/databases/<database>/password` | password |
| Database server administrator logins on managed servers | `servers/<server>/connections/<connection>/admin` | password |
| App databases created by guided setup | `servers/<server>/databases/<database>/password` | password |
| Database engines the Manager installed (administrator login) | `servers/<server>/engines/<engine>/admin` | password |
| Application environment variables on managed servers | `servers/<server>/apps/<app>/env` | env bundle, as `.env` text |
| AI keys for managed servers | `servers/<server>/ai/api-key` | API key |
| Project databases (this Manager) | `deployer/<project>/database/password` | password |
| Project data services (this Manager) | `deployer/<project>/databases/<service>/password` | password |
| Database server connections (this Manager) | `manager/database-servers/<connection>/admin` | password |
| Cloudflare tokens | `integrations/cloudflare/<connection>/token` | API key |
| Git provider tokens (GitHub, GitLab, self-hosted) | `integrations/git/<connection>/token` | access token |
| The Manager's AI key | `integrations/ai/manager/api-key` | API key |

Left out on purpose:

- **Webhook secrets.** Incoming pushes are checked against a hash of the stored ciphertext, so tagging it would break webhooks.
- **Short-lived job data**: job payloads, plans, results and pending password changes. They expire with the job.
- **Archived records of removed applications.**

## Secrets an application takes from the vault

Instead of typing a credential into an application's environment, set its value to a vault marker. The Manager stores only the marker, and every deploy (and console command) fills in the real value:

| Value | What the deploy gets |
|---|---|
| `vault:generate` | A 32-character password, generated on the first deploy and the same on every deploy after |
| `vault:generate:password:48` | The same, 48 characters |
| `vault:generate:key` | A random key, 32 bytes, base64url. `vault:generate:key:64` for 64 bytes |
| `vault:provided` | A value a person adds once in the vault. Until then the deploy stops and names the exact path |
| `vault:<path>` | Any existing vault secret, e.g. `vault:servers/acme-sql-01-1a2b3c4d/databases/payroll-5e6f7a8b/password` |

Generated and provided values live at `deployer/<app>/<environment>/<NAME>`, for example `deployer/payroll-api-5e6f7a8b/production/DB_PASSWORD`. Markers work in the environment editor and in `.env` / `.env.local` files, for applications on managed servers and for applications this Manager runs itself.

- On managed servers, the agent receives the real values in the environment and `.env` files of the deploy job; the Manager's database keeps only the markers.
- For applications this Manager runs, the `.env` files on disk keep the markers, and the real values are passed to builds and to PM2 as environment variables, which apps read ahead of `.env` files (Next.js, dotenv, Laravel). Deploys, restarts and start-method switches all fill them in.
- A malformed marker (`vault:generte`) is refused when the environment is saved, naming the variable.
- Angular (browser) apps cannot use markers: anything a browser build is given ships to every visitor. Keep those secrets in the app's backend.

- One vault call per deploy fetches everything, before the deploy transaction opens. Deploys running at the same time get the same generated values.
- A value changed in the vault reaches the next deploy. Markers suit secrets the application itself owns (signing keys, session secrets, tokens it checks); add a new version in the vault and deploy to rotate one. Database passwords the Manager creates keep coming from Storage, which also changes them on the database.
- If the vault is unreachable, deploys of applications that use markers stop with a clear error; other applications deploy as before. Plain values keep working without the vault.
- The Manager's key needs **Can edit** on `deployer` (already part of setup step 2).

The vault client comes from the npm package [`@synergyafriq/vault`](https://www.npmjs.com/package/@synergyafriq/vault) (source: [dotaziz/synergy-vault](https://github.com/dotaziz/synergy-vault)). Update it with `npm install @synergyafriq/vault@latest`.

## Forms

Every secret field in the Manager uses `SecretField` (`components/ui/secret-field.tsx`):

- Passwords the Manager creates (database, service and server administrator passwords) offer **Generate**, at least 16 characters, and **Fill from vault**.
- Values issued elsewhere (Cloudflare and Git tokens, the AI key, SSH and sudo passwords) offer **Fill from vault**.
- The SSH private key is a multi-line field (`SecretField multiline`): **Fill from vault**, show, hide and copy, but no **Generate**, since a key pair's public half must already be on the server. Store keys in the vault as type `ssh_credential` under `servers/`. A filled key stays hidden until shown.
- Manager sign-in passwords (Settings: your new password, a new user's temporary password) offer **Generate**, at least 12 characters, and are never stored in the vault.
- **Fill from vault** is shown to administrators only, matching the Manager's other credential reveals. Every fill is logged in the vault with its purpose.
- What a form saves is copied into the vault by the next sync, within about five minutes, so nothing needs a separate save step.

Left plain on purpose: the sign-in page and the "current password" box.
