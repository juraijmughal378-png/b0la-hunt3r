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
| DVGA (operator-run, not started by the tool) | loopback only, operator-chosen port | GraphQL BOLA target for `gql-live --dvga-url`; command injection by design, never expose beyond loopback. Probe fake-server verified 2026-12-21; real run pending operator start + two provisioned accounts. |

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

**Restored 2026-12-07 after a VM replacement wiped the system
packages:** Java, PostgreSQL, nginx and Docker were all gone.
Java 21 is now the Temurin JRE at `~/opt/java21` (downloaded from
Adoptium; apt's `openjdk-21-jre-headless` is unlocatable — the
Ubuntu archive indexes never download from the configured mirror,
though `azure.archive.ubuntu.com` works for the main archive).
PostgreSQL 16 + nginx were reinstalled from the Ubuntu archive
(`apt-get install -y postgresql-16 nginx`) and the cluster, role
and `crapi` database recreated by `start-crapi.sh`. Two fixes
landed the same day: `start-crapi.sh` now falls back to
`$HOME/opt/java21/bin` (a manual `/usr/lib/jvm` symlink is wiped
by service restarts, as `/usr` additions are ephemeral — the
symlink is still recreated for the apt path, but the script no
longer depends on it), and the fresh nginx install runs as
`www-data`, which cannot read the workspace — `/etc/nginx/nginx.conf`
now sets `user root;` as this README always documented. After the
restore, accounts were re-provisioned (`labs/reprovision.py`) and
the workshop migrations + seed re-run; all six services pass the
smoke test. Juice Shop had died during the same restarts and was
restarted; its accounts were re-registered too.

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
set to 127.0.0.1). Lab accounts: `alice@lab.local` / `bob@lab.local`;
their current passwords live only in the gitignored
`labs/.seed-state.json` (the 2026-12-03 OTP rotation replaced the
original `LabPass123!`), and their tokens are in the gitignored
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

**VM restart wipes both lab databases (2026-12-04).** A VM restart
kills every lab process *and* resets the databases: the Postgres
cluster comes back without the `crapi` database (crAPI logins then
answer "Given Email is not registered!"), and Juice Shop reseeds a
fresh SQLite database (the stored JWTs point at user rows that no
longer exist — address creation then fails with `SQLITE_CONSTRAINT:
FOREIGN KEY constraint failed`, and `GET /api/Addresss` returns
empty). MongoDB data survives (it lives under `labs/native/mongo/`),
so the old community canary posts are still there and get reused.
Recovery is one command — `labs/reprovision.py` (run from the repo
root with the project venv): it logs in with the passwords kept in
the gitignored `labs/.seed-state.json`, re-registers any missing
account, and rewrites both identities files with fresh JWTs. Two
things it learned the hard way: crAPI's signup form requires a
`number` field (a dummy lab value, **unique per account** — a
reused number is rejected with 403 "Number already registered!"),
and Juice Shop registers with just email + password + password
repeat (no security question needed). After reprovisioning, run
`labs/seed_and_record.py` to re-seed vehicles/canary objects and
re-record — then re-run the workshop Django migrations + seed
against the fresh database (`manage.py migrate` +
`seed_database` in `labs/native/services/workshop-app`, with the
project venv and `labs/native/crapi.env` loaded; without this the
workshop answers 500 `relation "product" does not exist` to every
authenticated call and the 6 shop operations stay uncovered) and
finally `labs/record_coverage.py` to restore the full 50-exchange
recordings (24/44 operations covered by both identities).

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

## crAPI recording coverage (measured 2026-12-03)

Measured with `b0la_hunt3r/coverage.py` against the canonical
spec (`labs/specs/crapi-openapi-spec.json`, 44 operations) and the
recordings produced by `labs/record_coverage.py` (exports in
`labs/recordings/`, gitignored; machine-readable detail in
`labs/recordings/crapi-coverage.json`). Re-measured 2026-12-04
after the lab reset and workshop repair: still **24/44, all 24
by both identities** (the workshop repair restored the 6 shop
operations that a missing Django schema had knocked out).

- **Before: 4 of 44** operations covered (dashboard, vehicles,
  vehicle location, community post read).
- **After: 24 of 44 — every covered operation exercised by BOTH
  alice and bob**, each acting on its own objects:
  - Community (6/6): create post, recent posts, read post, comment,
    new-coupon, validate-coupon. (The community service takes the
    coupon `amount` as a string; the spec's integer type has
    drifted from the app.)
  - Identity (6): dashboard, vehicles, vehicle location,
    add_vehicle, resend_email, forget-password. `resend_email`
    issues a fresh VIN/pincode pair, so each identity now owns a
    second vehicle.
  - Workshop (12): list/create products, create/list/update/return
    orders, apply_coupon, return_qr_code, mechanic directory,
    service_requests, contact_mechanic, management user list (the
    last answers 200 to an ordinary user token — that is crAPI's
    own broken access control, recorded as-is).
- **OwnershipMap from these recordings: 78 distinct objects —
  alice 51, bob 27** — with 22 bare-ID conflicts (the same small
  integer IDs recur across unrelated tables, so bare `owner_of()`
  cannot resolve them; endpoint-scoped attribution verifies PASS
  for every seeded canary, which is why the Oracle keys on
  endpoint + ID). Re-measured 2026-12-04 after the lab reset:
  **111 objects — alice 72, bob 39**, 27 conflicts (the fresh
  databases + re-seed created second vehicles and new orders;
  the map is bigger, the canary checks still all PASS).
- **Juice Shop has no spec for its main API.** Its `/api-docs`
  serves the stock Swagger UI pointed at the petstore demo, and
  the `swagger.yml` shipped in the distribution
  (`labs/specs/juice-shop-spec.yml`) covers only the 1-operation
  B2B `/orders` endpoint. So Juice Shop scans that need a spec
  (coverage, exposure undeclared-fields, dependency graph) run
  crAPI-only; Juice runs the sensitive-name scan only.
- Lab repair along the way: the workshop service answered 500 to
  every authenticated call (`relation "order" does not exist`) —
  its migrations had been applied to a different database than
  the one Postgres now serves. Re-running `manage.py migrate` +
  `seed_database` against the live `crapi` database fixed it; all
  workshop flows above ran after the repair.
- Password state: the OTP flow (forget-password → check-otp)
  rotated both lab accounts to known passwords, now kept only in
  the gitignored `labs/.seed-state.json`. Both check-otp versions
  (v2, v3) and login verified live with a raw client for both
  identities; the pre-existing JWTs stayed valid throughout.

### Not exercised (20), with reasons

| Operation | Reason |
| --- | --- |
| POST /identity/api/auth/login | Verified live (raw client) after the OTP rotation; not recorded — request body is the account password, response body is a fresh JWT, and Recorder exports never contain auth material. |
| POST /identity/api/auth/v2/check-otp | Verified live (raw client, OTP rotation); not recorded — request body sets the account password. |
| POST /identity/api/auth/v3/check-otp | Verified live (raw client, OTP rotation); not recorded — request body sets the account password. |
| POST /identity/api/auth/signup | Creates a new account; outside the two provisioned identities (alice/bob were provisioned through it earlier today). |
| POST /identity/api/auth/v2.7/user/login-with-token | Needs an emailed login token; no spec operation issues one and the lab mailbox holds none. |
| POST /identity/api/auth/v4.0/user/login-with-token | Needs an emailed login token; no spec operation issues one and the lab mailbox holds none. |
| POST /identity/api/v2/user/change-email | Starts an email-change round trip keyed by the account email; stranding risk for the provisioned identities and the seed tooling that maps them by email. |
| POST /identity/api/v2/user/verify-email-token | Completes the change-email flow above; not started. |
| POST /identity/api/v2/user/reset-password | Request body is a new account password (auth material); the OTP rotation already gives the accounts known passwords. |
| POST /identity/api/v2/user/pictures | Binary multipart upload; the Recorder sends text bodies and cannot carry binary file content. |
| POST /identity/api/v2/user/videos | Binary multipart upload; the Recorder sends text bodies and cannot carry binary file content. |
| GET /identity/api/v2/user/videos/{video_id} | No owned video exists and none can be created (upload above); pre-seeded videos belong to non-lab users — cross-identity territory, out of scope for a recording session. |
| PUT /identity/api/v2/user/videos/{video_id} | No owned video exists (see upload). |
| DELETE /identity/api/v2/user/videos/{video_id} | No owned video exists (see upload). |
| GET /identity/api/v2/user/videos/convert_video | Needs an owned converted video; none exists (see upload). |
| DELETE /identity/api/v2/admin/videos/{video_id} | No owned video exists (see upload); also an admin route. |
| POST /workshop/api/mechanic/signup | Creates a mechanic account; outside the two provisioned identities. |
| GET /workshop/api/mechanic/receive_report | In the real flow the workshop server calls this itself when contact_mechanic runs (it did, server-side); not a user-called operation. |
| GET /workshop/api/mechanic/mechanic_report | contact_mechanic returned no report id in this build, so there is no report to read back. |
| GET /workshop/api/shop/orders/{order_id} | Attempted for both identities; the by-id order read makes a server-side external call (api.mypremiumdealership.com) that stalls in this environment and the read timed out before any response was recorded. The same orders were exercised via orders/all, PUT and return_order. |
