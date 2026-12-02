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
