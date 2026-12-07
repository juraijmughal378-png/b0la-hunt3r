#!/bin/bash
# Start the native crAPI lab stack (no containers) — loopback only.
# Order: Postgres -> MongoDB (auth) -> MailHog -> identity -> community
# -> workshop -> nginx front-end on :8888. Idempotent: skips what is up.
# Usage: ./start-crapi.sh  (run from labs/native/)
#
# Every long-lived process is started with `nohup ... & disown` and its PID
# recorded in logs/*.pid (read by stop-crapi.sh). A foreground subshell that
# backgrounds a daemon would hang this script: bash waits for a subshell's
# background jobs, so subshells are backgrounded as a whole instead.
set -u
cd "$(dirname "$0")"

# Java is installed at /usr/lib/jvm but not on PATH after VM replacements
# (2026-12-06: crAPI would not restart — `java: command not found`).
# 2026-12-07: the apt Java package is unavailable (archive indexes
# incomplete), so Java 21 is the Temurin JRE at $HOME/opt/java21
# (downloaded from Adoptium, persists across restarts); /usr/lib/jvm
# is only a symlink to it and manual /usr additions are wiped by
# service restarts, so prefer the apt path when it exists and fall
# back to $HOME/opt/java21.
if [ -d /usr/lib/jvm/java-21-openjdk-amd64/bin ]; then
    export PATH="/usr/lib/jvm/java-21-openjdk-amd64/bin:$PATH"
elif [ -d "$HOME/opt/java21/bin" ]; then
    export PATH="$HOME/opt/java21/bin:$PATH"
fi

log() { echo "[start-crapi] $*"; }

# --- PostgreSQL 16 (system cluster, loopback only) -----------------------
if pg_lsclusters | grep -q "16  main.*online"; then
    log "postgres already online"
else
    sudo pg_ctlcluster 16 main start && log "postgres started"
fi
sudo -u postgres psql -tc "SELECT 1 FROM pg_roles WHERE rolname='admin'" | grep -q 1 \
    || sudo -u postgres psql -c "CREATE ROLE admin LOGIN PASSWORD 'crapisecretpassword';"
sudo -u postgres psql -tc "SELECT 1 FROM pg_database WHERE datname='crapi'" | grep -q 1 \
    || sudo -u postgres psql -c "CREATE DATABASE crapi OWNER admin;"

# --- MongoDB 7.0 (tarball, loopback only, auth on) -----------------------
MONGO_BIN=./mongo/mongodb-linux-x86_64-ubuntu2204-7.0.14/bin/mongod
if pgrep -f "mongod --dbpath ./mongo/data" >/dev/null; then
    log "mongod already running"
else
    mkdir -p mongo/data mongo/log
    $MONGO_BIN --dbpath ./mongo/data --bind_ip 127.0.0.1 --port 27017 \
        --auth --fork --logpath ./mongo/log/mongod.log >/dev/null
    log "mongod started (auth on)"
fi

# --- MailHog (loopback only) ---------------------------------------------
mkdir -p logs
if curl -s --max-time 2 -o /dev/null http://127.0.0.1:8025/api/v2/messages; then
    log "mailhog already up"
else
    mkdir -p mailhog/log
    nohup ./mailhog/mailhog -api-bind-addr 127.0.0.1:8025 \
        -ui-bind-addr 127.0.0.1:8025 -smtp-bind-addr 127.0.0.1:1025 \
        > ./mailhog/log/mailhog.log 2>&1 < /dev/null &
    echo $! > logs/mailhog.pid
    disown
    log "mailhog started"
fi

# --- Shared env -----------------------------------------------------------
set -a; . ./crapi.env; set +a

# --- Identity service (Java 17+ JAR) --------------------------------------
# NOTE: -Djava.net.preferIPv4Stack=true is REQUIRED on this VM: Java's
# default IPv6-mapped sockets to 127.0.0.1 never reach the IPv4 listeners
# (pgjdbc then fails with "Protocol error. Session setup failed.").
# sslmode=disable: loopback lab, Postgres snakeoil TLS is not usable here.
if curl -s --max-time 2 -o /dev/null http://127.0.0.1:8080/identity/health_check; then
    log "identity already up"
else
    JWKS=$(openssl base64 -in services/identity/default_jwks.json -A)
    nohup java -Djava.net.preferIPv4Stack=true -Xmx512m \
        -jar services/identity/identity-service-1.0-SNAPSHOT.jar \
        --app.jwksJson="$JWKS" \
        --spring.datasource.url=jdbc:postgresql://127.0.0.1:5432/crapi?sslmode=disable \
        > logs/identity.log 2>&1 < /dev/null &
    echo $! > logs/identity.pid
    disown
    log "identity starting (wait ~20s)"
fi

# --- Community service (static Go binary) ---------------------------------
if curl -s --max-time 2 -o /dev/null http://127.0.0.1:8087/community/home; then
    log "community already up"
else
    (cd services/community && exec env SERVER_PORT=8087 TLS_ENABLED=false \
        TLS_CERTIFICATE=certs/server.crt TLS_KEY=certs/server.key \
        ./main > ../../logs/community.log 2>&1 < /dev/null) &
    echo $! > logs/community.pid
    disown
    log "community starting"
fi

# --- Workshop service (Django + gunicorn, loopback bind) ------------------
if curl -s --max-time 2 http://127.0.0.1:8000/workshop/api/shop/products \
        -H "Authorization: Bearer invalid" | grep -q "JWT Token required"; then
    log "workshop already up"
else
    (cd services/workshop-app && exec env SERVER_PORT=8000 TLS_ENABLED=false \
        ../../venv-workshop/bin/gunicorn --workers=1 --threads=20 \
        --timeout 60 --bind 127.0.0.1:8000 --log-level=info crapi_site.wsgi \
        > ../../logs/workshop.log 2>&1 < /dev/null) &
    echo $! > logs/workshop.pid
    disown
    log "workshop starting"
fi

# --- nginx front-end on :8888 (loopback only) ------------------------------
if [ ! -e /etc/nginx/sites-enabled/crapi ]; then
    sudo cp nginx-crapi.conf /etc/nginx/sites-available/crapi
    sudo ln -sf /etc/nginx/sites-available/crapi /etc/nginx/sites-enabled/crapi
    sudo rm -f /etc/nginx/sites-enabled/default
fi
if pgrep -x nginx >/dev/null; then
    sudo nginx -s reload 2>/dev/null || sudo nginx
else
    sudo nginx
fi
log "nginx up"

# Services boot at different speeds (identity ~15s, community seeds data).
# Wait for each one before the smoke test, or the script's own final check
# reports services that are merely still starting.
wait_for() { # $1 = label, $2 = url
    for _ in $(seq 1 60); do
        if curl -s --max-time 2 -o /dev/null "$2"; then
            log "$1 up"
            return 0
        fi
        sleep 1
    done
    log "$1 did NOT come up in 60s — check logs/$1.log"
    return 1
}
wait_for identity http://127.0.0.1:8080/identity/health_check
wait_for community http://127.0.0.1:8087/community/home
wait_for workshop http://127.0.0.1:8000/workshop/api/shop/products

python3 ../smoke_test.py
