#!/usr/bin/env bash
# One-time set-up of the cloud server that runs the lab 24/7 (DEPLOYMENT.md, section 5).
#
#   Run as root, or with sudo from the server's admin account, on a NEW Ubuntu 24.04 LTS server, x86 or ARM,
#   with at least 4 GB of memory:
#       sudo bash setup_server.sh
#
# It can be run again safely: every step checks what is already there. It installs and configures only;
# it never starts the lab, never copies a secret and never opens a port other than SSH.
#
#   1. Security updates that install themselves, and a 2 GB swap file (ClamAV briefly needs about
#      twice its memory while it loads new signatures)
#   2. Firewall: everything coming in is refused except SSH. The lab itself needs no inbound port: Docker
#      publishes Nginx on 127.0.0.1 only, and cloudflared dials out to Cloudflare. UFW is set up (SSH only,
#      rate-limited).
#   4. Docker Engine and Compose, from Docker's own package repository
#   5. cloudflared, from Cloudflare's own package repository (the tunnel's token is added by hand later)
#   6. The "ranlab" account that runs the lab, the lab and backup folders, and a read-only GitHub
#      deploy key (the repository is private)
#   7. The lab's code, cloned once the deploy key has been added on GitHub
#   8. The systemd units for automatic deployment and backups (installed, NOT enabled)
set -euo pipefail

LAB_USER=ranlab
LAB_DIR=/opt/ran-lab
BACKUP_DIR=/var/backups/ran-lab
REPO=git@github.com:Hussaindx3/Beyon-Project-.git
BRANCH=main
# GitHub's published Ed25519 host key fingerprint:
# https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/githubs-ssh-key-fingerprints
GITHUB_ED25519_FINGERPRINT="SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"

say() { printf '\n== %s\n' "$*"; }
die() { printf '\nSTOPPED: %s\n' "$*" >&2; exit 1; }

# The admin's SSH keys, to copy to the lab's account: the account that ran sudo, else root's.
# Lines with options such as command="..." are left out: some cloud images put only such a line in root's file,
# which turns every login away ("Please login as the user ubuntu").
admin_keys() {
    local home=/root
    if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    fi
    grep -E '^(ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com) ' \
        "$home/.ssh/authorized_keys" 2>/dev/null || true
}

firewall() {
    apt-get -y -q install ufw
    ufw default deny incoming
    ufw default allow outgoing
    ufw limit OpenSSH
    ufw --force enable
}

main() {
    [ "$(id -u)" -eq 0 ] || die "run as root: sudo bash setup_server.sh"
    # shellcheck disable=SC1091
    . /etc/os-release
    [ "${ID:-}" = ubuntu ] || die "this script is written for Ubuntu 24.04 LTS"
    local arch
    arch=$(dpkg --print-architecture)
    case "$arch" in
        amd64|arm64) ;;
        *) die "choose an x86 (amd64) or ARM (arm64) server; this one is $arch" ;;
    esac
    export DEBIAN_FRONTEND=noninteractive

    say "1. Updates and swap"
    apt-get update -q
    apt-get -y -q upgrade
    apt-get -y -q install ca-certificates curl git unattended-upgrades
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
    if ! swapon --show --noheadings | grep -q .; then
        fallocate -l 2G /swapfile
        chmod 600 /swapfile
        mkswap /swapfile >/dev/null
        swapon /swapfile
        grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    fi

    say "2. Firewall: SSH only"
    firewall

    say "3. SSH: keys only"
    [ -n "$(admin_keys)" ] || die "no SSH key found for the admin account: add yours in the provider's console first, or you would be locked out"
    cat > /etc/ssh/sshd_config.d/60-ran-lab.conf <<'EOF'
# RAN lab (DEPLOYMENT.md section 5): keys only
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
X11Forwarding no
EOF
    sshd -t || die "the SSH configuration is not valid; nothing was reloaded"
    systemctl reload ssh

    say "4. Docker Engine and Compose"
    if ! command -v docker >/dev/null; then
        install -m 0755 -d /etc/apt/keyrings
        curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
        chmod a+r /etc/apt/keyrings/docker.asc
        echo "deb [arch=$arch signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu ${UBUNTU_CODENAME:-$VERSION_CODENAME} stable" \
            > /etc/apt/sources.list.d/docker.list
        apt-get update -q
        apt-get -y -q install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    fi
    systemctl enable --now docker

    say "5. cloudflared"
    if ! command -v cloudflared >/dev/null; then
        install -m 0755 -d /usr/share/keyrings
        curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg -o /usr/share/keyrings/cloudflare-main.gpg
        echo 'deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared any main' \
            > /etc/apt/sources.list.d/cloudflared.list
        apt-get update -q
        apt-get -y -q install cloudflared
    fi

    say "6. The ranlab account, folders and deploy key"
    id "$LAB_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$LAB_USER"
    # Membership of "docker" is equal to root on this server: only the lab's own account has it
    usermod -aG docker "$LAB_USER"
    install -d -m 700 -o "$LAB_USER" -g "$LAB_USER" "/home/$LAB_USER/.ssh"
    admin_keys > "/home/$LAB_USER/.ssh/authorized_keys"
    chown "$LAB_USER:$LAB_USER" "/home/$LAB_USER/.ssh/authorized_keys"
    chmod 600 "/home/$LAB_USER/.ssh/authorized_keys"
    install -d -m 750 -o "$LAB_USER" -g "$LAB_USER" "$LAB_DIR"
    install -d -m 700 -o "$LAB_USER" -g "$LAB_USER" "$BACKUP_DIR"

    local key="/home/$LAB_USER/.ssh/github_deploy"
    if [ ! -f "$key" ]; then
        sudo -u "$LAB_USER" ssh-keygen -q -t ed25519 -N '' -C "ran-lab-server deploy key (read-only)" -f "$key"
    fi
    # GitHub's host key, checked against the fingerprint GitHub publishes (no blind trust on first use)
    local known="/home/$LAB_USER/.ssh/known_hosts"
    if ! sudo -u "$LAB_USER" ssh-keygen -F github.com -f "$known" >/dev/null 2>&1; then
        local scanned
        scanned=$(ssh-keyscan -t ed25519 github.com 2>/dev/null)
        [ "$(printf '%s\n' "$scanned" | ssh-keygen -lf - | awk '{print $2}')" = "$GITHUB_ED25519_FINGERPRINT" ] \
            || die "github.com's host key does not match the fingerprint GitHub publishes"
        printf '%s\n' "$scanned" | sudo -u "$LAB_USER" tee -a "$known" >/dev/null
    fi
    cat > "/home/$LAB_USER/.ssh/config" <<EOF
Host github.com
    IdentityFile $key
    IdentitiesOnly yes
EOF
    chown "$LAB_USER:$LAB_USER" "/home/$LAB_USER/.ssh/config"
    chmod 600 "/home/$LAB_USER/.ssh/config"

    say "7. The lab's code"
    if [ ! -d "$LAB_DIR/.git" ]; then
        if ! sudo -u "$LAB_USER" git clone --quiet --branch "$BRANCH" "$REPO" "$LAB_DIR"; then
            echo
            echo "GitHub refused the clone. Add this PUBLIC key as a deploy key, read-only (\"Allow write access\" OFF):"
            echo "  GitHub > Hussaindx3/Beyon-Project- > Settings > Deploy keys > Add deploy key"
            echo
            cat "$key.pub"
            echo
            die "then run this script again"
        fi
    fi
    # Empty folders the lab expects: data/ is mounted read-only into the API (synthetic files only)
    install -d -m 750 -o "$LAB_USER" -g "$LAB_USER" "$LAB_DIR/data" "$LAB_DIR/secrets"
    chmod 700 "$LAB_DIR/secrets"

    say "8. systemd units (installed, not enabled)"
    install -m 644 "$LAB_DIR"/infra/cloud/ran-deploy.service "$LAB_DIR"/infra/cloud/ran-deploy.timer \
        "$LAB_DIR"/infra/cloud/ran-backup.service "$LAB_DIR"/infra/cloud/ran-backup.timer \
        "$LAB_DIR"/infra/cloud/ran-watchdog.service "$LAB_DIR"/infra/cloud/ran-watchdog.timer /etc/systemd/system/
    systemctl daemon-reload

    say "Done"
    cat <<EOF
Next (DEPLOYMENT.md, section 6): copy .env and the secrets folder from the laptop, restore the database,
check it, then connect the tunnel. Only after that, as root: systemctl enable --now ran-deploy.timer ran-backup.timer ran-watchdog.timer
EOF
}

main "$@"
exit $?
