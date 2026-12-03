#!/bin/bash
# Stop the native crAPI lab stack (leaves Postgres cluster + data in place).
# Usage: ./stop-crapi.sh  (run from labs/native/)
set -u
cd "$(dirname "$0")"

log() { echo "[stop-crapi] $*"; }

kill_pidfile() { # $1 = logs/<name>.pid
    if [ -f "$1" ]; then
        pid=$(cat "$1")
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" && log "$(basename "$1" .pid) stopped (pid $pid)"
        else
            log "$(basename "$1" .pid) already gone"
        fi
        rm -f "$1"
    else
        log "no pidfile $1 (already stopped?)"
    fi
}

# Workshop runs under gunicorn: kill the master, the worker follows.
kill_pidfile logs/workshop.pid
kill_pidfile logs/community.pid
kill_pidfile logs/identity.pid
kill_pidfile logs/mailhog.pid

./mongo/mongodb-linux-x86_64-ubuntu2204-7.0.14/bin/mongod --dbpath ./mongo/data \
    --shutdown >/dev/null 2>&1 && log "mongod stopped"
sudo nginx -s stop 2>/dev/null && log "nginx stopped"
log "done (Postgres cluster left running; stop it with: sudo pg_ctlcluster 16 main stop)"
