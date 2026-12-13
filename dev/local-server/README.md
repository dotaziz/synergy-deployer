# Local server simulation

Runs a disposable Ubuntu "server" (systemd + SSH) and an HTTPS proxy in front of your local Manager,
so you can onboard a server, deploy apps, install databases and test the vault end to end on one machine.

## Start

1. Start the Manager: `npm run dev -- -p 4300` (any port; set `MANAGER_PORT` in `.env` if not 4300).
2. Create `dev/local-server/.env` with a root password for the simulated server:
   `printf 'SERVER_ROOT_PASSWORD=%s\n' "$(openssl rand -base64 18 | tr -d '/+=')" > .env`
3. `docker compose up -d --build` (from this folder).
4. Export the proxy's CA, which the agent must trust:
   `docker compose exec -T manager-proxy cat /data/caddy/pki/authorities/local/root.crt > manager-ca.crt`

## Onboard the server

In Manager: **Servers → Add server**, Linux, then **Connect with SSH**:

| Field | Value |
|---|---|
| Server IP or hostname | `127.0.0.1` |
| SSH port | `2222` |
| SSH username / password | `root` / the password in `.env` |
| Manager HTTPS address | `https://host.docker.internal:9443` |
| Private Manager certificate | contents of `manager-ca.crt` |

Check the fingerprint against `docker compose exec server-1 ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`.

## Deploy an app

Import a public repository (for example `https://github.com/heroku/node-js-getting-started`), and for
**Address** choose **Institution LAN / private IP** with the container IP
(`docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' manager-local-server-1-1`)
and port `8443`. Open `https://<container-ip>:8443` from the host.

Databases: **Infrastructure → Runtimes & tools → PostgreSQL → Install** with the same SSH details.

## Inspect and reset

- Agent log: `docker compose exec server-1 journalctl -u manager-agent -f`
- Shell: `docker compose exec server-1 bash`
- Remove everything: `docker compose down -v` (then remove the server in Manager).

## Network exposure

Everything listens on this machine only: the published ports on `127.0.0.1`, and the proxy on `127.0.0.1` plus the docker0 bridge (`172.17.0.1`), which is what `host.docker.internal` reaches from the container. The server is privileged and logs in as root with a password, so do not publish it on other interfaces. If your docker0 bridge has another address, set `DOCKER_HOST_IP` for the proxy.
