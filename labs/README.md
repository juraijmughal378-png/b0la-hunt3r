# Lab targets

B0LA-HUNT3R is developed and benchmarked against two deliberately vulnerable
local applications. **These are the only default in-scope targets** — the
scope guard (`b0la_hunt3r/scope.py`) allows `localhost` / `127.0.0.1` / `::1`
and refuses everything else unless the operator explicitly extends the
allowlist for a target they own or are authorised to test.

| Target | URL | Why |
|---|---|---|
| OWASP crAPI | http://127.0.0.1:8888 | Primary benchmark target. API-first app built around the OWASP API Security Top 10, with well-known BOLA flaws (e.g. other users' vehicle details and orders). |
| OWASP Juice Shop | http://127.0.0.1:3000 | Secondary target. Broad vulnerable web app, useful for recorder/crawler coverage. |
| MailHog (crAPI mail) | http://127.0.0.1:8025 | Catches crAPI's signup/OTP emails so lab accounts can be provisioned. |

## Start

```bash
cd labs
docker compose pull
docker compose up -d
docker compose ps        # wait until the services are up
```

Then open http://127.0.0.1:8888 (crAPI) and http://127.0.0.1:3000
(Juice Shop) and register **two lab accounts per target** — call them
`alice` and `bob`. Verify crAPI signups in MailHog at
http://127.0.0.1:8025. Copy each account's session material into your local
identities file (see `../b0la-hunt3r.example.yaml`); never commit real
credentials.

## Stop

```bash
docker compose down          # stop the labs, keep the data volumes
docker compose down -v       # stop and wipe lab data (fresh accounts next run)
```

## Safety

- Both apps are intentionally insecure. Every port in
  `docker-compose.yml` is bound to `127.0.0.1` only — keep it that way.
  Never port-forward the labs or run them on a shared/production host.
- crAPI is a multi-service stack; this compose file mirrors the upstream
  OWASP crAPI deployment layout (`deploy/docker` in the OWASP/crAPI repo).
  If upstream changes its services, prefer the upstream compose file and
  re-apply the `127.0.0.1` bindings.

## Running the labs on this VM (2026-12-02 findings)

**Containers cannot run on this VM — verified, not assumed.** Docker was
installed (docker.io 29.1.3, daemon starts with
`--iptables=false --bridge=none`) and image pulls work, but no container
can start:
- Docker: the cell has no `CAP_NET_ADMIN` in the host network namespace,
  so the daemon cannot create a bridge, iptables rules, or a container
  network sandbox (`operation not permitted` on all three).
- Podman in a manually created user namespace
  (`labs/podman-userns.sh`, which does work — `id` shows uid 0 with full
  capabilities inside): the kernel permits only a single-uid map here,
  `NoNewPrivs=1` neuters the setuid `newuidmap` helper, and a seccomp
  filter (`Seccomp: 2`, 4 filters) blocks the `proc` mount inside nested
  namespaces — every OCI runtime mounts `/proc` in the container, so no
  container can start (verified: a minimal nested pid namespace cannot
  mount proc either, while a tmpfs mount in the same namespace succeeds).
- The `podman-userns.sh` wrapper is kept in the repo as the documented
  route for a machine where those restrictions do not apply; on this VM
  it only proves the namespace itself can be created.

**Native path (no containers):** `docker-compose.yml` stays the portable
definition for a normal Docker host. On this VM the labs must run natively:
- Juice Shop: **running natively — see the verified section below.** (An
  older source checkout exists at `~/workspace/labs-src/juice-shop`; it is
  not used — the official prebuilt release below is used instead.)
- crAPI natively needs PostgreSQL + MongoDB + the four service binaries
  (JARs can be extracted from the pulled images with `docker save`).
  Not attempted yet — a job for a later day-step, not today's.
- Until crAPI is up, `python3 labs/smoke_test.py` reports crAPI and
  MailHog down and exits 1; that is the honest signal, not a test failure.

### Native run (no Docker) — Juice Shop, verified 2026-12-02

The user approved running Juice Shop natively on this VM. Verified working
with the **official prebuilt release** (not a source clone):

1. Download and verify (SHA-256 is the digest published on the release):
   ```bash
   mkdir -p labs/juice-shop-runtime && cd labs/juice-shop-runtime
   curl -sSL -o juice-shop.tgz \
     https://github.com/juice-shop/juice-shop/releases/download/v20.5.0/juice-shop-20.5.0_node22_linux_x64.tgz
   sha256sum juice-shop.tgz
   # expect: 575002323d9b26d543d713f09998830ff540fe59c041acb66dad631b23f9c210
   tar xzf juice-shop.tgz        # extracts juice-shop_20.5.0/
   ```
   `labs/juice-shop-runtime/` is gitignored — the runtime is never committed.
2. Bind loopback only. Upstream calls `server.listen(port)` with no host,
   which binds **all** interfaces, so start it through this launcher
   (save as `start-localhost.js` inside `juice-shop_20.5.0/`):
   ```js
   // Force Juice Shop to bind 127.0.0.1 only by injecting the loopback
   // host into listen() for the app port, then load the real entry point.
   const net = require('net')
   const PORT = Number(process.env.PORT || 3000)
   const origListen = net.Server.prototype.listen
   net.Server.prototype.listen = function (...args) {
     if (typeof args[0] === 'number' && args[0] === PORT &&
         (args.length === 1 || typeof args[1] === 'function')) {
       args.splice(1, 0, '127.0.0.1')
     }
     return origListen.apply(this, args)
   }
   require('./build/app')
   ```
3. Start / stop:
   ```bash
   cd labs/juice-shop-runtime/juice-shop_20.5.0
   nohup node start-localhost.js > ../juice-shop.log 2>&1 &
   # stop:  pkill -f start-localhost.js
   ```
   Startup takes ~40 s (database sync + seed data) before it answers.
4. Verified results (2026-12-02, system Node v24.22.1 — the package
   targets Node 22 in `engines`, but its native deps are N-API and load
   fine on 24; `require('sqlite3')` checked before starting):
   - Log: `Server listening on port 3000`; `GET http://127.0.0.1:3000/` → 200.
   - Listener is loopback-only: `/proc/net/tcp` shows port 3000 on
     `0100007F` (127.0.0.1), and a request via the VM's external
     interface address is refused.
   - API alive: `GET /rest/products/search?q=apple` returns product JSON.
   - `python3 labs/smoke_test.py` → Juice Shop **OK (HTTP 200)**; crAPI
     and MailHog still down, so the script still exits 1 overall.
   - The process is left running (loopback-only) for the benchmark work;
     stop it with the `pkill` command above. Its log is at
     `labs/juice-shop-runtime/juice-shop.log`.
