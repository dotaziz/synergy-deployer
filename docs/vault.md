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
- If someone adds a value in the vault anyway, the sync does not overwrite it: that credential's copy fails, naming the path and version, until the credential is changed in the Manager or the newer vault version is disabled. A vault that already holds the Manager's value (a copy interrupted before the Manager recorded it) is reused, not copied again.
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
| `vault:deployer/shared/<path>` | A secret an administrator shares with applications, e.g. a token several apps use |
| `vault:deployer/app-<this app's id>/<path>` | One of the application's own secrets, e.g. from another of its environments |

Generated and provided values live at `deployer/app-<application id>/<environment>/<NAME>`, labelled with the app's name, for example `deployer/app-5e6f7a8b-1111-2222-3333-444444444444/production/SESSION_SECRET`. The folder follows the application's id, so renaming an app keeps its secrets; changing its environment name starts a new folder. Markers work in the environment editor and in `.env` / `.env.local` files, for applications on managed servers and for applications this Manager runs itself.

- On managed servers, the agent receives the real values in the environment and `.env` files of the deploy job; the Manager's database keeps only the markers.
- For applications this Manager runs, the `.env` files on disk keep the markers, and the real values are passed as environment variables, which apps read ahead of `.env` files (Next.js, dotenv, Laravel). Deploys, restarts, start-method switches, console commands and workers all fill them in. The real values do reach two files only the Manager's own account can read: PM2's saved process list (`dump.pm2`) and the previous release's rollback definition (`pm2-previous.config.json`).
- Only the effective value counts: a marker in `.env` that `.env.local` overrides is ignored (Laravel reads `.env` only).
- References read only the application's own folder and `deployer/shared/`. Another application's secrets, the database passwords the sync keeps under `deployer/`, and server logins and integration tokens (`servers/`, `integrations/`, `manager/`) stay out of reach, since operators can edit environments. To share a value, an administrator puts it under `deployer/shared/`.
- Deployment logs hide the values the vault filled in (6 characters or longer), also when a build prints them.
- Disabling or destroying every version of a generated secret takes it out of use: the next deploy stops and says so, instead of quietly generating a new value. Enable a version, add one, or delete the secret to have a new one generated.
- A misspelled marker (`vault:generte`, `vault:provded`) is refused when the environment is saved, naming the variable. Other values that happen to start with `vault:` (a cache prefix such as `vault:sessions`) are ordinary values.
- Values a browser could read cannot use markers: anything in Angular apps, and public variables elsewhere (`NEXT_PUBLIC_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `GATSBY_*`), which frameworks build into client code. Keep those secrets in the app's backend. A public variable also cannot expand a variable the vault fills in, directly (`NEXT_PUBLIC_URL=postgres://app:$DB_PASSWORD@db`) or through another variable (`NEXT_PUBLIC_DSN=$DATABASE_URL`), since the framework would build the real value in.
- Only administrators can run an application's local console. Its commands run as the Manager's own system user, so they could read the Manager's vault key and other settings.
- The storage panel's environment sync fills in vault values when it restarts the application. If they cannot be read, the file is still written but the application is not restarted, and the message says why.
- Worker logs hide vault and `.env` values, as application logs do.
- If an env file of an application that uses markers cannot be read (a `.env.production` that is a folder, say), deploys, restarts, workers and console commands stop and name the file, rather than run with a marker's text in place of its value.
- Markers in `.env.production` and `.env.production.local` are filled in too, for the applications this Manager runs: frameworks load those files in production.

- One vault call per deploy fetches everything, before the deploy transaction opens. Deploys running at the same time get the same generated values.
- A value changed in the vault reaches the next deploy. Markers suit secrets the application itself owns (signing keys, session secrets, tokens it checks); add a new version in the vault and deploy to rotate one. Database passwords the Manager creates keep coming from Storage, which also changes them on the database.
- If the vault is unreachable, deploys, restarts, workers and console commands of applications that use markers stop with a clear error, so nothing runs with a marker's text in place of its value; other applications deploy as before, and git commands in the console still work. Plain values keep working without the vault.
- A value that contains a single quote or a line break keeps its marker line in the `.env` file, since no double-quoted form reads back identically in every parser; the environment variable carries the real value.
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
