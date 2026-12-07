# Deploying VaultShield

This is the canonical, reproducible deployment method. It lives in the repository
so the service can be built and started from any clean checkout.

## Option A — Docker (recommended for production)

```bash
./scripts/deploy.sh
```

This does `docker build -t vaultshield .` (using `spring/Dockerfile`) and runs a
container on port `8090`, mounting a named volume `vaultshield-data` at
`/root/.vaultshield` so vault data survives restarts.

The Compose equivalent is:

```bash
cd spring && docker compose up --build
```

## Option B — local JVM via Maven (no Docker)

```bash
./scripts/deploy.sh --local
```

Equivalent to:

```bash
cd spring
mvn spring-boot:run -Dspring-boot.run.arguments=--server.port=8090
```

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `VAULTSHIELD_PORT` | `8090` | HTTP listen port |
| `VAULTSHIELD_FILE` | `~/.vaultshield/vault.json` | Location of the encrypted vault file |

Vault data is always written **outside the repository** (default
`~/.vaultshield/vault.json`), so secrets never end up in the project tree.

## Verification (no ad-hoc scripts required)

The repository ships a full test suite that exercises the same paths the live
service serves:

```bash
npm test              # Node core: crypto round-trip, tamper rejection, policy, generator
cd spring && mvn test # Spring Boot: boundary tests incl. CSRF, rate-limit, 401, tamper
```

Once running, smoke-check the service:

```bash
curl -i http://127.0.0.1:8090/api/entries   # expect 401 (auth-gated) — service is up
```

A 200/400 on the API confirms the server is serving; a 401 is the correct
security response for an unauthenticated call.

---

## Option C — Render (cloud PaaS)

Render deploys the Docker image directly from this repository.

### Prerequisites
- Your repo on GitHub: `https://github.com/Punit200320/PASSWORD_MANAGER`
- A Render account (render.com)

### Steps
1. Push the repo to GitHub (includes `render.yaml`).
2. In the Render Dashboard: **New → Blueprint** → connect the GitHub repo.
   Render reads `render.yaml` and provisions a Web Service automatically.
   (Or use the "Render Blueprint" GitHub App installed on the repo.)
3. Render builds `spring/Dockerfile`, injects `$PORT`, and runs the container.
4. Open the service URL Render assigns → create your vault.

### What `render.yaml` configures
- **Runtime:** Docker (`dockerContext: ./spring`, `dockerfilePath: ./spring/Dockerfile`).
- **Port:** the `ENTRYPOINT` listens on `$PORT` (Render) or 8090 (local).
- **Health check:** `/api/health` returns `200` (public endpoint added for
  orchestrators) — used by Render to consider the service healthy.
- **Persistent disk:** mounted at `/var/data`; vault file is set to
  `/var/data/vault.json` via `VAULTSHIELD_FILE`, so encrypted data survives
  redeploys. Note: Render **free tier does not support disks** — on Free the
  filesystem is ephemeral and the vault resets on redeploy.
- **Memory:** `JAVA_OPTS=-Xmx256m` keeps it within Starter limits.

### Throw-away check
```bash
curl -i https://<your-render-url>/api/health   # expect 200 {"status":"UP"}
```

