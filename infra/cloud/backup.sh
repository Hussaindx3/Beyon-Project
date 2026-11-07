#!/usr/bin/env bash
# Database backup on the cloud server (DEPLOYMENT.md, section 7), the same method as runbook section 7:
# the audit chain's anchor file is copied FIRST, so no anchor can point at an event the backup does not hold.
#
#   Daily by ran-backup.timer, before every deployment by deploy.sh, or by hand (as ranlab):
#       /opt/ran-lab/infra/cloud/backup.sh [label]
#
# Files (readable by ranlab only) in /var/backups/ran-lab:
#   randb_<UTC time>_<label>.dump  (+ .sha256)   and   chain_anchors_<UTC time>_<label>.jsonl
# Kept 14 days on the server. They hold password hashes and encrypted values: confidential.
# A copy must also leave the server (section 7): a backup kept only on the server is lost with the server.
set -euo pipefail

main() {
    local lab_dir=${LAB_DIR:-/opt/ran-lab}
    local dir=${BACKUP_DIR:-/var/backups/ran-lab}
    local keep_days=${BACKUP_KEEP_DAYS:-14}
    local label=${1:-daily}
    [[ "$label" =~ ^[a-z0-9-]{1,20}$ ]] || { echo "label: lower-case letters, digits and - only" >&2; return 2; }

    umask 077
    cd "$lab_dir"
    local stamp dump
    stamp=$(date -u +%Y-%m-%d_%H%M%S)
    dump="$dir/randb_${stamp}_${label}.dump"

    if ! docker compose cp api:/anchors/chain_anchors.jsonl "$dir/chain_anchors_${stamp}_${label}.jsonl" 2>/dev/null; then
        echo "backup: no anchor file copied (the API is not running, or no anchor was written yet)" >&2
    fi
    # pg_dump runs inside the db container; written to a temporary name, renamed only when complete
    docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$dump.part"
    mv "$dump.part" "$dump"
    (cd "$dir" && sha256sum "$(basename "$dump")" > "$(basename "$dump").sha256")

    find "$dir" -maxdepth 1 -type f \( -name 'randb_*' -o -name 'chain_anchors_*' \) -mtime +"$keep_days" -delete
    echo "backup: $dump ($(du -h "$dump" | cut -f1))"
}

main "$@"
exit $?
