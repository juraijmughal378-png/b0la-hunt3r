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
- crAPI natively: **running — see the verified section below.**
  `python3 labs/smoke_test.py` now exits 0 with all three services up.

### Native run (no Docker) — crAPI, verified 2026-12-03

The full upstream stack runs natively from the service images (JARs/binaries
extracted with `docker create` + `docker cp` — no container ever starts):

- **PostgreSQL 16** (apt) — cluster `16/main` on 127.0.0.1:5432, role `admin` /
  db `crapi` (upstream lab defaults). Start: `sudo pg_ctlcluster 16 main start`.
- **MongoDB 7.0.14** (official tarball in `labs/native/mongo/`, auth on,
  `admin` / `crapisecretpassword` created as root).
- **MailHog v1.0.1** (binary in `labs/native/mailhog/`) — API/UI on
  127.0.0.1:8025, SMTP on 127.0.0.1:1025. Note: both `-api-bind-addr` and
  `-ui-bind-addr` must be 127.0.0.1:8025 or the second bind fails.
- **Identity** — `identity-service-1.0-SNAPSHOT.jar` (Java 21) on :8080.
- **Community** — static Go binary `main` on :8087.
- **Workshop** — Django 4.1.13 + gunicorn on 127.0.0.1:8000, venv at
  `labs/native/venv-workshop/` (pinned requirements install clean on
  Python 3.12 after `apt install libpq-dev python3-dev`; `setuptools==80.9.0`
  is pinned because newer setuptools dropped `pkg_resources`, which
  `django-extended-choices` still imports).
- **Web** — system nginx on 127.0.0.1:8888 serving the extracted React build
  and proxying `/identity|/community|/workshop|/mailhog/` (plain-HTTP
  stand-in for the image's OpenResty config; see `labs/native/nginx-crapi.conf`).
  nginx runs as `root` (`user root;` in `/etc/nginx/nginx.conf`) because the
  workspace is not world-readable.

One-command start/stop (from `labs/native/`):

```bash
./start-crapi.sh   # Postgres, Mongo, MailHog, 3 services, nginx; ends with the smoke test
./stop-crapi.sh    # stops everything except the Postgres cluster
```

All values live in `labs/native/crapi.env` (upstream compose env with hosts
set to 127.0.0.1). Lab accounts: `alice@lab.local` / `bob@lab.local`
(password `LabPass123!`); their tokens are in the gitignored
`labs/identities.lab.yaml` (re-login when the 7-day JWTs expire).
**Re-verified 2026-12-03:** the accounts were missing from the identity
database on re-check (the stored JWTs were well-formed but the service
answered "Given Email is not registered!"), so both accounts were
re-registered via `/identity/api/auth/signup` — the signup emails landed
in MailHog as expected — and fresh tokens were written to the identities
file. Authenticated calls (`GET /identity/api/v2/vehicle/vehicles`)
return 200 for both identities. The same two accounts also exist on
Juice Shop (registered via `POST /api/Users`); their tokens live in the
gitignored `labs/identities.juice.lab.yaml`.

**Two VM-specific fixes, verified by experiment (2026-12-03):**

1. Java must run with `-Djava.net.preferIPv4Stack=true`. By default Java
   opens IPv6 sockets with IPv4-mapped addresses (`::ffff:127.0.0.1`) and on
   this VM those never reach IPv4 listeners — pgjdbc then fails with
   `Protocol error. Session setup failed.` before any packet is sent
   (proven with a fake server + strace; plain IPv4 sockets work fine).
2. The JDBC URL needs `?sslmode=disable`. With the default `prefer`, the
   driver starts a TLS handshake that the egress proxy intercepts
   (observed cert CN `htch-runtime`), so the handshake fails.

**Known upstream quirk:** `GET /workshop/api/shop/orders` with no order id
returns Django 500 (`Order.DoesNotExist` uncaught); `/orders/1` and
`/orders/all` work. That is crAPI's own code, not this setup.

Docker note: `docker pull` only works after restarting the daemon with
`--storage-driver=vfs` — overlay2 mounts fail on this VM
(`failed to mount ... overlay ... invalid argument`).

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

5. Self-update routes (learned 2026-12-03): `PUT`/`DELETE
   /api/Users/:id` are **deny-all by design** — `build/server.js`
   mounts them with `security.denyAll()` (an express-jwt middleware
   keyed with a random secret), so they answer 401
   (`DECODER routines::unsupported` as the RS256 token fails key
   decoding) for every caller, on any Node version. This is the
   app working as intended, not a runtime fault: RS256 auth under
   `isAuthorized()` (e.g. `GET /api/Users/:id`) works fine on the
   stock Node 24 — no Node 22 install is needed. For self-update
   probing use `/api/Addresss` instead: `POST /api/Addresss`
   creates an address for the caller and `PUT /api/Addresss/:id`
   updates it, both behind `appendUserId()`, which force-sets
   `UserId` from the caller's token (so owner reassignment via the
   request body is neutralised server-side).
