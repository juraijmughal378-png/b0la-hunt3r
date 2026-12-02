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
- Juice Shop: clone `juice-shop/juice-shop`, `npm install`, `npm start`
  (port 3000). A checkout already exists at `~/workspace/labs-src/juice-shop`.
  **Do not start it yet:** the checkout was flagged by an execution-risk
  check when fetched — running its code needs the user's explicit go-ahead
  first.
- crAPI natively needs PostgreSQL + MongoDB + the four service binaries
  (JARs can be extracted from the pulled images with `docker save`).
  Not attempted yet — a job for a later day-step, not today's.
- Until a lab is actually up, `python3 labs/smoke_test.py` is expected
  to report all three services down (exit 1); that is the honest signal,
  not a test failure.
