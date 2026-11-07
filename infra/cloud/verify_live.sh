#!/usr/bin/env bash
# Checks the live lab on the server (DEPLOYMENT.md, phase F). Read-only unless --restart is given.
#
#   /opt/ran-lab/infra/cloud/verify_live.sh             as ranlab: every check below, PASS or FAIL each
#   /opt/ran-lab/infra/cloud/verify_live.sh --restart   also restarts the API and dashboard and checks that
#                                                       they come back and the data is still there
#
#   services    every service running; healthy where Docker checks health; migrate exited 0
#   web         /health and /health/db through Nginx on 127.0.0.1:8443
#   antivirus   ClamAV reports the EICAR test file (made in memory) as a threat
#   database    the API account's privileges (app.db_checks)
#   ports       nothing listens on a public address except SSH (22)
#   start-up    Docker and cloudflared start with the server; the deploy, backup and watchdog timers are on
#   deployed    the running commit is the newest "production" on GitHub
#   backup      a database backup younger than 26 hours
# Ends with "Live check: PASS" or "Live check: FAIL".
set -euo pipefail

main() {
    local lab_dir=${LAB_DIR:-/opt/ran-lab}
    local base=${LIVE_BASE_URL:-https://127.0.0.1:8443}
    local backups=${BACKUP_DIR:-/var/backups/ran-lab}
    local deployed_file=${DEPLOY_STATE_DIR:-$HOME/.ran-deploy}/deployed
    local failed=0

    check() {   # check NAME DETAIL OK(0/1)
        if [ "$3" -eq 0 ]; then printf '[PASS] %-10s %s\n' "$1" "$2"; else printf '[FAIL] %-10s %s\n' "$1" "$2"; failed=1; fi
    }

    cd "$lab_dir"

    # services
    local bad
    bad=$(docker compose ps -a --format '{{.Service}} {{.State}} {{.Health}} {{.ExitCode}}' | awk '
        $1 == "migrate" { if ($2 != "exited" || $NF != 0) print $1; next }
        $2 != "running" || ($3 != "" && $3 != "healthy" && $3 != "0") { print $1 }' | tr '\n' ' ')
    check services "${bad:+not running or not healthy: }${bad:-all running, healthy where checked}" "$([ -z "$bad" ]; echo $?)"

    # web
    local health db
    health=$(curl -fsSk --max-time 10 "$base/health" 2>/dev/null || true)
    db=$(curl -fsSk --max-time 10 "$base/health/db" 2>/dev/null || true)
    check web "/health: ${health:-no answer}; /health/db: ${db:-no answer}" \
        "$([[ "$health" == *'"ok"'* && "$db" == *'"ok"'* ]]; echo $?)"

    # antivirus
    local av
    av=$(docker compose exec -T api python -m app.antivirus 2>&1 | tail -1 || true)
    check antivirus "${av:-no answer}" "$([[ "$av" == "EICAR test file: threat"* ]]; echo $?)"

    # database
    local dbc rc
    if dbc=$(docker compose exec -T api python -m app.db_checks 2>&1); then rc=0; else rc=1; fi
    check database "$(tail -1 <<<"${dbc:-no answer}")" "$rc"

    # ports: listeners on a public address, other than SSH (127.0.0.53%lo is the system's own DNS resolver)
    local open
    open=$(ss -Htln | awk '{print $4}' | grep -v -E '^(127\.[0-9.]+(%[a-z0-9]+)?|\[::1\]|::1):[0-9]+$' \
        | grep -v -E ':22$' | sort -u | tr '\n' ' ' || true)
    check ports "${open:+public listeners besides SSH: }${open:-only SSH on public addresses}" "$([ -z "$open" ]; echo $?)"

    # start-up
    local off="" unit
    for unit in docker.service cloudflared.service; do
        systemctl is-enabled --quiet "$unit" 2>/dev/null || off+="$unit "
    done
    for unit in ran-deploy.timer ran-backup.timer ran-watchdog.timer; do
        systemctl is-active --quiet "$unit" 2>/dev/null || off+="$unit "
    done
    check start-up "${off:+not on: }${off:-Docker, cloudflared and the three timers start by themselves}" "$([ -z "$off" ]; echo $?)"

    # deployed
    local want have
    git fetch --quiet origin production 2>/dev/null || true
    want=$(git rev-parse --short origin/production 2>/dev/null || echo "?")
    have=$(cut -c1-7 "$deployed_file" 2>/dev/null || echo "none")
    check deployed "running $have, production is $want" "$([ "$have" = "$want" ]; echo $?)"

    # backup
    local newest
    newest=$(find "$backups" -maxdepth 1 -name 'randb_*.dump' -mmin -1560 2>/dev/null | sort | tail -1)
    check backup "${newest:-no backup in the last 26 hours}" "$([ -n "$newest" ]; echo $?)"

    # restart (optional): the lab comes back by itself and keeps its data
    if [ "${1:-}" = "--restart" ]; then
        local before after i
        before=$(docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "SELECT count(*) FROM audit.audit_event"' 2>/dev/null || echo "?")
        docker compose restart api dashboard >/dev/null
        for i in $(seq 36); do
            curl -fsSk --max-time 5 "$base/health/db" >/dev/null 2>&1 && break
            sleep 5
        done
        after=$(docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "SELECT count(*) FROM audit.audit_event"' 2>/dev/null || echo "?")
        check restart "audit events before $before, after $after (the restart itself may add a few)" \
            "$([[ "$before" =~ ^[0-9]+$ && "$after" =~ ^[0-9]+$ && "$after" -ge "$before" ]] && curl -fsSk --max-time 5 "$base/health/db" >/dev/null 2>&1; echo $?)"
    fi

    if [ "$failed" -eq 0 ]; then echo "Live check: PASS"; else echo "Live check: FAIL"; fi
    return "$failed"
}

main "$@"
exit $?
