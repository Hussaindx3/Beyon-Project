# Deployment: the lab on a cloud server (24/7)

| | |
|---|---|
| **Status** | **No server yet; provider to be chosen.** Oracle Cloud Always Free was tried and dropped on 8 November 2026 (progress log). Azure is the next provider to assess. The Render path (`HOSTING_OPTIONS.md`, PR #101) stays the on-demand fallback. Record each step in `docs/worklog.md` only when it is run and seen. |
| **What is ready** | Everything that does not depend on the provider: the server set-up script, automatic deployment from CI, backups, the watchdog, the live check (`infra/cloud/`, tested in `tests/test_cloud_hosting.py`) |
| **Gates** | 1. The written OK of Information Security naming the provider and the region (phase B). 2. No cost you have not agreed to. No real data moves before both. |

## 1. Architecture

```
browser ──HTTPS──► Cloudflare Access (unchanged: invited e-mails, one-time PIN)
                     ▼
                   Cloudflare Tunnel ◄── cloudflared on the server (dials out, no inbound port)
                     ▼
 Cloud server      Nginx on 127.0.0.1:8444 (the tunnel's door: dashboard and /guard/reports only)
 x86 or ARM          ▼
 4 GB or more      dashboard · api · jobs · antivirus (ClamAV) · db (PostgreSQL 17) · anchors volume · secrets/
 Ubuntu 24.04        (the same docker-compose.yml as the laptop: internal networks, read-only containers)
                     ▲
 GitHub production ──┘ every 5 minutes the server pulls "production" (main after CI passed), builds, then replaces
```

The same lab as on the laptop: the database stays on Docker's internal network and **never reaches the
internet**; Nginx stays on `127.0.0.1` (SR-08); ClamAV stays. The server accepts SSH only (keys only); the web goes
through the tunnel.

## 2. What the server needs (any provider)

| Need | Why |
|---|---|
| Ubuntu 24.04 LTS (not a "minimal" image), x86 or ARM | `setup_server.sh` is written and tested for it; every image and Python package of the lab exists for both |
| **4 GB of memory or more** | ClamAV about 1 GB, the rest of the lab about 1.3 GB, plus the system; the script adds 2 GB of swap |
| 30 GB of disk or more | Images, database, 14 days of backups |
| A public address with **SSH (port 22) the only port in**, everything out allowed | Set-up and updates; the web never comes in (the tunnel dials out) |
| A region Information Security approves | Phase B |
| A cost you agreed to, ideally $0, and no way to be charged by surprise (a budget alert where the provider has one) | Gate 2 |

## 3. Already done (on the laptop and in GitHub)

| Done | Seen |
|---|---|
| `docker-compose.yml` uses `clamav/clamav:1.5.4-debian`, published for x86 **and ARM** | Antivirus healthy on the laptop; EICAR detected |
| `infra/cloud/setup_server.sh`: x86 or ARM; Docker's packages for the machine's own architecture; UFW SSH only; SSH keys only; only plain admin keys copied to the lab account | `tests/test_cloud_hosting.py` (the firewall step run for real on Linux) |
| Every Python package of the API and dashboard found as ready-made ARM wheels (Python 3.12) | `pip download --only-binary` for aarch64 |
| CI (tests, Bandit, gitleaks, image builds) and the `production` branch it moves after every check passed | Runs green on GitHub |
| `deploy.sh`, `backup.sh`, `watchdog.sh`, `verify_live.sh`, the systemd units, `server.env.example`, `row_counts.sql` | Tested; none depends on the provider or the processor |

## 4. Phase B: approval (Information Security and supervisor)

A request naming **the provider and the region**, saying: synthetic data only; the same Cloudflare Access gate and
the lab's own sign-in; the database never on the internet; no inbound port except SSH with keys; keys on the server
and in the offline copy, never in GitHub; ClamAV kept; daily backups, weekly copy off the server; stop switch:
`systemctl stop cloudflared` on the server or delete the tunnel; end of pilot 31 December 2026, when the server, its
backups, the tunnel and the deploy key are deleted. **The Oracle approval (UAE East, Dubai) does not carry over to
another provider.** Record the decision here.

| Decision | |
|---|---|
| Provider and region | — |
| Approved by, date, conditions | — |

## 5. Phases C and D: the account and the server

**Account (you):** your own e-mail, multi-factor authentication on, a budget alert if the provider has one. The
provider-specific steps are written here once the provider is chosen.

**SSH key on the laptop** (already made on 7 November 2026: `%USERPROFILE%\.ssh\id_ed25519.pub`). Only the `.pub`
file is ever pasted anywhere; the private file never leaves the laptop. Once the server exists, add to
`%USERPROFILE%\.ssh\config` (`SERVER`: its public address, `ADMIN`: the admin account the provider created):

```
Host ran-admin
    HostName SERVER
    User ADMIN
    IdentityFile ~/.ssh/id_ed25519
Host ran-lab
    HostName SERVER
    User ranlab
    IdentityFile ~/.ssh/id_ed25519
```

`ADMIN` has `sudo`; `ranlab` runs the lab (Docker, no `sudo`). Root cannot log in.

**Set-up** (laptop, Command Prompt, in `C:\Projects\Beyon-Project-`):

```
scp infra\cloud\setup_server.sh ran-admin:
ssh ran-admin sudo bash setup_server.sh
```

The first run stops at the GitHub deploy key: add it (read-only) and run the second line again; it ends with
`== Done`. It installs updates, a 2 GB swap file, UFW (SSH only), SSH keys only, Docker, cloudflared, the `ranlab`
account, the clone in `/opt/ran-lab` and the systemd units (not enabled).

**Checks.** As `ran-admin`: `sudo ufw status` (SSH only); `free -h` (4 GB or more and 2 GB of swap). As `ran-lab`:
`docker run --rm alpine:3 wget -q --spider https://github.com && echo ok` (ClamAV's updates and the builds need the
internet). Then build once, without any secret: `cd /opt/ran-lab && docker compose build` (warnings that
`POSTGRES_DB` is not set are expected until `.env` arrives in phase E). Nothing on the server is ever edited by
hand: code arrives only from GitHub.

## 6. Phase E: move the lab (one evening; the laptop's lab is the way back)

Not run yet anywhere: the exact commands, in order. `SERVER` is the server's public address. You type every
command that touches the secrets, the dump or `.env`.

**1. Laptop** (Command Prompt, in `C:\Projects\Beyon-Project-`, on `main`):

```
git switch main
git pull
docker compose up --build -d
.venv\Scripts\python -m tools.restore_drill
sc stop cloudflared
docker compose stop dashboard api jobs
mkdir backups\move
docker compose cp api:/anchors/chain_anchors.jsonl backups\move\chain_anchors.jsonl
docker compose exec -T db sh -c "pg_dump -U $POSTGRES_USER -d $POSTGRES_DB -Fc" > backups\move\randb.dump
certutil -hashfile backups\move\randb.dump SHA256
docker compose exec -T db sh -c "psql -U $POSTGRES_USER -d $POSTGRES_DB -At -F ' '" < infra\cloud\row_counts.sql > backups\move\row_counts_laptop.txt
```

The drill must end with `Restore drill: PASS` before anything is stopped. From `sc stop` on, nothing writes to
the laptop's database. Write down the SHA-256.

**2. Copy** (`.env` must hold no password or key any more; if it does, first
`.venv\Scripts\python -m app.make_secrets --remove-from-env`):

```
ssh ranlab@SERVER "mkdir -m 700 move"
scp .env ranlab@SERVER:/opt/ran-lab/.env
scp secrets\postgres_password secrets\app_db_password secrets\jwt_secret secrets\record_hmac_key secrets\audit_chain_key secrets\data_encryption_key secrets\tls_cert secrets\tls_key ranlab@SERVER:/opt/ran-lab/secrets/
scp backups\move\* ranlab@SERVER:move/
```

**3. Server** (`ssh ran-lab`):

```
cd /opt/ran-lab
sed -i 's/^ENABLE_DOCS=.*/ENABLE_DOCS=false/' .env
chmod 600 .env && chmod 644 secrets/* && chmod 700 secrets
sha256sum ~/move/randb.dump
docker compose build
docker compose up -d db migrate
docker compose ps -a migrate
docker compose run --rm --no-deps -T --entrypoint sh api -c 'cat > /anchors/chain_anchors.jsonl' < ~/move/chain_anchors.jsonl
docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < ~/move/randb.dump
docker compose up -d
```

The SHA-256 must equal the laptop's; `migrate` must show `Exited (0)` before the restore (it creates the `ran_app`
account the restored tables are granted to, as runbook section 7 restores). Secret files are `644` inside a `700`
folder: the containers' own users must read the file they are given; nobody else on the server can reach the folder.

**4. Checks, all before the web address moves** (server, in `/opt/ran-lab`):

| Check | Command | Expected |
|---|---|---|
| Services | `docker compose ps` | all `Up`/`healthy`; `migrate` `Exited (0)`; antivirus healthy within 2 minutes |
| API and database | `curl -sk https://127.0.0.1:8443/health/db` | `{"database":"ok"}` |
| Same rows | `docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F " "' < infra/cloud/row_counts.sql \| diff --strip-trailing-cr - ~/move/row_counts_laptop.txt` | no output |
| Keys read the data | `docker compose exec -T api python -m app.restore_check < ~/move/chain_anchors.jsonl` | chain valid; every seal verified; nothing mismatched, unsealed, missing or with an unknown key |
| Privileges | `docker compose exec api python -m app.db_checks` | every check passed |
| Antivirus | `docker compose exec api python -m app.antivirus` | `EICAR test file: threat` |

**Any failure: stop.** On the laptop, `docker compose start api dashboard jobs` and `sc start cloudflared` put
everything back as it was.

5. **Web address:** delete the route from the laptop's tunnel; create a new tunnel for the server, install its
   connector there (`sudo cloudflared service install <token>`, pasted in the SSH session only); route
   `lab.ranguard.tech` → `https://127.0.0.1:8444`, *No TLS Verify*; Cloudflare's *Tunnel Health Alert* by e-mail.
   On the laptop: `sc config cloudflared start= disabled`.
6. **Automation:** `sudo systemctl enable --now ran-deploy.timer ran-backup.timer ran-watchdog.timer`; a first
   backup by hand (`sudo -u ranlab /opt/ran-lab/infra/cloud/backup.sh first`).

## 7. Phase F: production tests (record each as a TC-)

* **On the server, as `ranlab`:** `/opt/ran-lab/infra/cloud/verify_live.sh --restart` must end `Live check: PASS`:
  services healthy, `/health` and `/health/db`, ClamAV's EICAR test, the database privileges, no public port but
  SSH, Docker, cloudflared and the three timers starting by themselves, the running commit equal to `production`,
  a backup from the last 26 hours, and the API and dashboard back after a restart with the data still there.
  Run it again after `sudo reboot` (as the admin) and a few minutes' wait.
* **From outside, laptop on another network or phone hotspot:** `curl -sI https://lab.ranguard.tech/dashboard/`
  answers `302` to `….cloudflareaccess.com` (the gate is in front; HTTPS by Cloudflare's certificate).
* **With the laptop switched off**: a phone on mobile data opens `https://lab.ranguard.tech/dashboard/`.
* **Idle requirement:** no visit for 2 hours, then a visit: the dashboard answers at once (no wake-up). Again after 24 hours.
* Sign-in and every role's pages; an upload and a validation run; *Check a file* with the EICAR test file →
  blocked by ClamAV; refresh and direct links.
* `sudo reboot` the server: everything returns by itself (`restart: unless-stopped`, cloudflared as a service).
* A small commit merged into `main` is live within 5 minutes; a failed build leaves the site up.
* A RAN Guard tester's report arrives.

## 8. Phase G: after it works

* **Close SSH to the internet** where the provider allows it (a bastion service, or SSH from your address only).
* **Monitoring:** an e-mail when the server stops; the provider's budget alert.
* **Disk backup** (snapshot) once a month if the provider includes it.
* **Documents:** a DC- entry; the threat model (the provider's access, the deploy path from `main` through CI to
  `production`, SSH while open); `docs/handover/runbook.md` and `web_access.md` (the server instead of the laptop);
  `README.md`; `docs/worklog.md`.

## 9. Running it

| When | What |
|---|---|
| Every change | Branch, pull request (CI runs the tests, Bandit, gitleaks and the image builds), merge into `main`; CI runs again and moves `production` to it; the server deploys `production` within 5 minutes (`journalctl -u ran-deploy`) |
| Every 2 minutes (automatic) | The watchdog restarts a service Docker reports unhealthy, and the API and Nginx after 3 failed `/health` checks; at most 3 restarts per service per hour, then "WATCHDOG GIVES UP" in `journalctl -u ran-watchdog` |
| Every day (automatic) | Database backup on the server, 14 days kept (`/var/backups/ran-lab`) |
| Every week | Copy the latest backup to the laptop (`scp`), then the offline medium |
| Every month | `sudo reboot` after updates; restore drill on the laptop with the server's backup; the provider's bill shows only what you agreed to |
| Something looks wrong | `sudo systemctl stop cloudflared` on the server ends all web access at once |
| End of pilot (31 Dec 2026) | Delete the tunnel and route, the server and its backups, the deploy key on GitHub; keep the last backup offline |

**Way back at any time:** the laptop's lab is never changed. Disabling the server's tunnel and re-enabling the
laptop's puts everything back. Rows written on the server would then need copying back.

**How the lab stays up, and what is not promised.** The application side recovers by itself: Docker restarts a
container that stops and starts all of them after a reboot (`restart: unless-stopped`); Docker, cloudflared and
the three timers start with the server; the watchdog restarts what runs but no longer answers; logs are rotated
(Docker 3 × 10 MB per container, journald). The infrastructure side is the provider's: a host failure or
maintenance takes the lab down until the server is back or rebuilt from a backup. Cloudflare's *Tunnel Health
Alert* e-mails you when the server stops answering. HTTPS is Cloudflare's certificate for `lab.ranguard.tech`; the
tunnel is a permanent, named connector run as a system service, not a temporary tunnel.

**Rolling back a bad release** (`ssh ran-lab`, in `/opt/ran-lab`): find the last good commit with
`git log --oneline -5 origin/production`, then `git checkout --detach <commit>` and `docker compose up -d --build`.
If that release changed the database, restore the `pre-deploy` backup taken just before it (runbook section 7).
Then revert the bad commit on GitHub with a pull request: CI promotes the revert and the timer deploys it.

## 10. Progress log

| Date | Done |
|---|---|
| 7 Nov 2026 | ClamAV image for x86 and ARM; server set-up for ARM (PR #97); CI with the `production` branch and the server's watchdog (PRs #99, #100); live check and server settings template (PR #102); Render fallback in PR #101 for review |
| 7–8 Nov 2026 | **Oracle Cloud Always Free tried**: approval reported for UAE East (Dubai); account and Resource Manager stack made; the network was created, but the VM failed six times between 7 Nov 17:45 and 8 Nov 07:57 UTC with "Out of host capacity" (no free Ampere A1 in Dubai, its only availability domain), at 1 OCPU with 6 GB and with 4 GB |
| 8 Nov 2026 | **Oracle dropped.** Its stack code, request and plan removed from the repository; the provider-neutral parts kept. Next: assess Azure |
| 8 Nov 2026 | **Oracle resources deleted** (PR #104 merged first): `ran-lab-vcn` with its subnet, internet gateway, route table and security list, then the Resource Manager stack. The stack's Destroy job could not run (Terraform's provider download failed with a 504 from github.com), so the VCN was deleted from the console (*Delete All*, which listed only those five resources). Seen afterwards in UAE East: no VCN, no stack, no instance. The Oracle account itself remains (Free Tier, nothing in it) |
