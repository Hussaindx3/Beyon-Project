#!/usr/bin/env bash
# Self-healing on the server (DEPLOYMENT.md, section 11). ran-watchdog.timer runs it every 2 minutes as "ranlab".
#
# Docker already restarts a container that STOPS (restart: unless-stopped) and starts everything after a reboot.
# This restarts what still runs but no longer works:
#   1. a service whose own Docker health check says "unhealthy" (it failed several checks in a row);
#   2. the API and Nginx, when https://127.0.0.1:8443/health has failed 3 checks in a row (the API has no Docker
#      health check of its own).
# At most 3 restarts per service per hour: a service that cannot start is not restarted forever. Instead the log
# says "WATCHDOG GIVES UP" for a person to look at (journalctl -u ran-watchdog). While a deployment runs, it waits.
set -euo pipefail

main() {
    local lab_dir=${LAB_DIR:-/opt/ran-lab}
    local state=${WATCHDOG_STATE_DIR:-$HOME/.ran-watchdog}
    local deploy_lock=${DEPLOY_STATE_DIR:-$HOME/.ran-deploy}/lock
    local health=${WATCHDOG_HEALTH_URL:-https://127.0.0.1:8443/health}
    local limit=3 window=3600 now
    now=$(date +%s)

    log() { printf '%s watchdog: %s\n' "$(date -u +%FT%TZ)" "$*"; }

    cd "$lab_dir"
    [ -f .env ] || return 0                                     # the lab is not set up yet: nothing to watch
    mkdir -p "$state"
    if [ -e "$deploy_lock" ]; then
        exec 8>"$deploy_lock"
        flock -n 8 || { log "a deployment is running: checking next time"; return 0; }
        exec 8>&-
    fi

    # true when the service may be restarted now (fewer than $limit restarts in the last hour), and records it
    may_restart() {
        local file="$state/restarts-$1" kept=() t
        [ -f "$file" ] && while read -r t; do
            [ $((now - t)) -lt "$window" ] && kept+=("$t")
        done < "$file"
        if [ "${#kept[@]}" -ge "$limit" ]; then
            printf '%s\n' "${kept[@]}" > "$file"
            return 1
        fi
        printf '%s\n' "${kept[@]}" "$now" | sed '/^$/d' > "$file"
    }

    restart() {
        local service
        for service in "$@"; do
            if may_restart "$service"; then
                log "restarting $service ($REASON)"
                docker compose restart "$service" >/dev/null
            else
                log "WATCHDOG GIVES UP on $service: restarted $limit times within an hour ($REASON); a person must look"
            fi
        done
    }

    # 1. services Docker reports unhealthy
    local service health_state
    while read -r service health_state; do
        if [ "$health_state" = unhealthy ]; then
            REASON="Docker health check: unhealthy" restart "$service"
        fi
    done < <(docker compose ps --format '{{.Service}} {{.Health}}')

    # 2. the API through Nginx
    local failures=0
    [ -f "$state/api-failures" ] && failures=$(cat "$state/api-failures")
    if curl -fsSk --max-time 10 "$health" >/dev/null 2>&1; then
        echo 0 > "$state/api-failures"
    else
        failures=$((failures + 1))
        echo "$failures" > "$state/api-failures"
        log "/health did not answer ($failures in a row)"
        if [ "$failures" -ge 3 ]; then
            echo 0 > "$state/api-failures"
            REASON="/health failed 3 times in a row" restart api proxy
        fi
    fi
}

main "$@"
exit $?
