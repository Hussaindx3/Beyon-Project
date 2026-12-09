#!/usr/bin/env bash
# Continuous deployment on the cloud server (DEPLOYMENT.md, section 9). ran-deploy.timer runs it every
# 5 minutes as "ranlab"; it can also be run by hand:  /opt/ran-lab/infra/cloud/deploy.sh
#
# When the deploy branch on GitHub ("production", set in ran-deploy.service: main after CI passed) has a
# commit the server is not running yet:
#   1. checks it out (the server never edits code: hand-made changes stop the deployment)
#   2. pulls the newest fixed-tag images and builds the lab's own images
#      -> if the build fails, the running lab is NOT touched, the code goes back to the running commit,
#         and that commit is skipped until a newer one arrives
#   3. backs up the database (backup.sh), because the migrate service may change it
#   4. recreates the changed containers (docker compose up -d), and the proxy too when infra/nginx changed (Nginx
#      reads its settings only when it starts), then waits for /health and /health/db
#      -> if the lab is not healthy after 3 minutes it says so and exits with an error; it does NOT go back
#         by itself, since a migration may already have changed the database (DEPLOYMENT.md, section 9)
#
# The whole script is inside main() so that bash has read all of it before "git checkout" replaces this file.
set -euo pipefail

main() {
    local lab_dir=${LAB_DIR:-/opt/ran-lab}
    local branch=${DEPLOY_BRANCH:-main}
    local state=${DEPLOY_STATE_DIR:-$HOME/.ran-deploy}
    local health=https://127.0.0.1:8443

    log() { printf '%s deploy: %s\n' "$(date -u +%FT%TZ)" "$*"; }

    cd "$lab_dir"
    mkdir -p "$state"
    exec 9>"$state/lock"
    flock -n 9 || { log "another deployment is running"; return 0; }

    [ -f .env ] || { log "no .env yet: finish DEPLOYMENT.md section 6 first"; return 1; }
    [ -s secrets/jwt_secret ] || { log "no secrets yet: finish DEPLOYMENT.md section 6 first"; return 1; }

    git fetch --quiet origin "$branch"
    local target current failed
    target=$(git rev-parse "origin/$branch")
    current=$(cat "$state/deployed" 2>/dev/null || true)
    failed=$(cat "$state/failed" 2>/dev/null || true)
    [ "$target" = "$current" ] && return 0
    [ "$target" = "$failed" ] && return 0          # this commit did not build: wait for a newer one

    if ! git diff --quiet || ! git diff --cached --quiet; then
        log "STOPPED: files in $lab_dir were changed by hand; the server only runs code from GitHub"
        return 1
    fi

    log "deploying ${target:0:12} (running: ${current:0:12})"
    git checkout --quiet --detach "$target"

    if ! docker compose pull --quiet --ignore-buildable; then
        log "could not pull images (network?); trying again at the next run"
        [ -n "$current" ] && git checkout --quiet --detach "$current"
        return 1
    fi
    if ! docker compose build --pull --quiet; then
        log "BUILD FAILED for ${target:0:12}: the running lab was not touched"
        echo "$target" > "$state/failed"
        [ -n "$current" ] && git checkout --quiet --detach "$current"
        return 1
    fi

    if docker compose ps --status running --services | grep -qx db; then
        "$lab_dir/infra/cloud/backup.sh" pre-deploy
    fi

    docker compose up -d --remove-orphans
    # Nginx reads its settings only when it starts, and "up -d" restarts it only when the API or the dashboard is
    # recreated: a change to infra/nginx alone reached the files but not the running Nginx, while the lab said
    # "deployed" (8 Dec, F-41). So the proxy is recreated whenever its settings changed (or nothing ran before).
    if [ -z "$current" ] || ! git diff --quiet "$current" "$target" -- infra/nginx; then
        log "Nginx settings changed: recreating the proxy"
        docker compose up -d --force-recreate --no-deps proxy
    fi
    local i
    for i in $(seq 36); do
        if curl -fsSk --max-time 5 "$health/health" >/dev/null && curl -fsSk --max-time 5 "$health/health/db" >/dev/null; then
            echo "$target" > "$state/deployed"
            rm -f "$state/failed"
            docker image prune -f >/dev/null
            log "deployed ${target:0:12}: healthy"
            return 0
        fi
        sleep 5
    done
    log "DEPLOYED ${target:0:12} BUT NOT HEALTHY after 3 minutes: see DEPLOYMENT.md section 9"
    echo "$target" > "$state/failed"
    return 1
}

main "$@"
exit $?
