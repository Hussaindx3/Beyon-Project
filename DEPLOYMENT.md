# Deployment: the lab on a cloud server (24/7)

| | |
|---|---|
| **Status** | **Live on Microsoft Azure since 9 November 2026**: Azure for Students, region Central India, one VM (`ranguard-vm`, B2als_v2, Ubuntu 24.04). `lab.ranguard.tech` and `ranguard.tech` reach it through the tunnel `ranguard-azure`; the laptop's lab is stopped and kept as the way back (section 9). Phases E and F were run that day (sections 6, 7 and 10). Oracle Cloud was tried and dropped on 8 November. Server until **10 January 2027**, then back to a laptop. |
| **What is ready** | Everything that does not depend on the provider: the server set-up script, automatic deployment from CI, backups, the watchdog, the live check (`infra/cloud/`, tested in `tests/test_cloud_hosting.py`) |
| **Gates** | 1. The written OK of Information Security naming the provider and the region (phase B): **not yet received for Azure**. The student chose to move on 9 November with synthetic data only and to ask for it afterwards; the stop switch is ready (section 9). 2. No cost you have not agreed to: **met**, paid from the Azure for Students credit (no card), with a budget alert (section 5). |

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
`systemctl stop cloudflared` on the server or delete the tunnel; end of the server 10 January 2027 (it was
31 December 2026 before Azure), when the server, its backups, the tunnel and the deploy key are deleted. **The
Oracle approval (UAE East, Dubai) does not carry over to another provider.** Record the decision here.

| Decision | |
|---|---|
| Provider and region | Microsoft Azure (Azure for Students subscription), Central India |
| Approved by, date, conditions | **Pending.** To ask with the end date 10 January 2027 (not 31 December 2026). Record it here when it arrives |

## 5. Phases C and D: the account and the server

**Account (you):** your own e-mail, multi-factor authentication on, a budget alert if the provider has one.

### Azure, as done on 9 November 2026

**Subscription:** Azure for Students (credit, no card). Its policy *Allowed resource deployment regions* allows five
regions only: `uaenorth`, `austriaeast`, `switzerlandnorth`, `centralindia`, `polandcentral`. In UAE North the
size wanted (B2als_v2) answered *NotAvailableForSubscription* and no ARM B-size was offered, so the server is in
**Central India**. There the portal priced B2als_v2 at **$0.0246 an hour (about $18 a month)**; with the disk and
the address, about **$49 in all to 10 January 2027** (estimate). B2pls_v2 (ARM) was refused with Trusted launch.

| Setting | Value |
|---|---|
| Resource group | `rg-ranguard` (*rg* = resource group: the folder that holds everything of the server, deleted as one) |
| VM | `ranguard-vm`, Central India, **B2als_v2** (2 vCPU AMD x64, 4 GiB), created 9 Nov 2026 |
| Image | Ubuntu Server 24.04 LTS, x64 Gen2 |
| Security type | Trusted launch (secure boot, vTPM) |
| Disk | 32 GiB Standard SSD, deleted with the VM |
| Network | Its own virtual network and subnet; a public address (Standard); private address `172.16.0.4` |
| Admin account | `ranguard`, SSH key only (the laptop's Ed25519 key; the private key never left the laptop) |
| Firewall (network security group `ranguard-vm-nsg`) | One inbound rule: SSH (22), **source the student's own address only (/32)**. The phone hotspot's address is a mobile one and may change: then SSH is refused until the rule's source is updated in the portal |
| Off | Auto-shutdown, Microsoft Entra login, managed identity |
| On | Boot diagnostics; the image's default patching; `unattended-upgrades` (set-up script) |
| Tags | `project=ranguard`, `owner=202204456`, `data=synthetic`, `delete-after=2027-01-10` |
| Budget (Cost Management) | `budget-ranguard`: billing-account scope, annual, **$90**, e-mail at 80% and 100% of actual cost |

The address of the server and of the student's network are not written here: they are in the portal and in
`%USERPROFILE%\.ssh\config` on the laptop.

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

Run once, on 9 November 2026 (Azure): the exact commands, in order, with what was seen (and the progress log).
`SERVER` is the server's public address. You type every command that touches the secrets, the dump or `.env`.
On the server, **`ran-lab`** (the `ranlab` account) runs `git`, `docker compose` and the scripts; **`ran-admin`**
runs every `sudo` command: `ranlab` has no `sudo`, on purpose.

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

*Seen 9 Nov:* the SHA-256 equal on both sides; `migrate` `Exited (0)`; `pg_restore` silent; after `up -d` every
service started, ClamAV `health: starting` for its first minutes, then healthy.

**4. Checks, all before the web address moves** (server, in `/opt/ran-lab`):

| Check | Command | Expected |
|---|---|---|
| Services | `docker compose ps` | all `Up`/`healthy`; `migrate` `Exited (0)`; antivirus healthy within 2 minutes |
| API and database | `curl -sk https://127.0.0.1:8443/health/db` | `{"database":"ok"}` |
| Same rows | `docker compose exec -T db sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -At -F " "' < infra/cloud/row_counts.sql \| diff --strip-trailing-cr - ~/move/row_counts_laptop.txt` | no output, or only `audit.audit_event`, `audit.chain_anchor` and `audit.integrity_check` higher on the server (the `jobs` container runs every job once when it starts) and `app.revoked_tokens` lower (expired revocations removed). Any other table: stop |
| Keys read the data | `docker compose exec -T api python -m app.restore_check < ~/move/chain_anchors.jsonl` | chain valid; every seal verified; nothing mismatched, unsealed, missing or with an unknown key |
| Privileges | `docker compose exec api python -m app.db_checks` | every check passed |
| Antivirus | `docker compose exec api python -m app.antivirus` | `EICAR test file: threat` |

**Any failure: stop.** On the laptop, `docker compose start api dashboard jobs` and `sc start cloudflared` put
everything back as it was.

*Seen 9 Nov, all passed:* every service `Up`, healthy where checked; `{"database":"ok"}`; rows: the only
differences were `audit.audit_event` 8,300 against 8,292, `audit.chain_anchor` 347 against 346 and
`audit.integrity_check` 423 against 422, every data table equal; `restore_check`: chain valid (8,300 events, 692
anchors checked, 345 from the file), **33,654 of 33,654 records verified**, 0 mismatched, unsealed, missing or with
an unknown key, `"ok": true`; `db_checks` **47/47**; ClamAV 1.5.4 (signatures 28178): `EICAR test file: threat`.

5. **Web address** (done 9 Nov). A hostname can be on one tunnel only, and the laptop's tunnel had both:

   1. Zero Trust > *Networks* > *Tunnels* > *Create Tunnel* > *Cloudflared*, name **`ranguard-azure`**;
      environment *Debian*, *64-bit*. Copy the command under **Install as service** (not *run tunnel (manual)*,
      which stops with the SSH session; and not the install block: `cloudflared` is already there).
   2. In `ssh ran-admin`, type **one space**, paste, Enter (with `HISTCONTROL=ignoreboth`, the default, a command
      that starts with a space is not kept in the history), then `clear`. Check with `systemctl is-active
      cloudflared` (`active`) and `systemctl is-enabled cloudflared` (`enabled`). **Never `systemctl status
      cloudflared`, and never copy that screen**: both show the command line, token included (F-38).
   3. The laptop's tunnel `ran-lab-laptop` > *Routes*: delete `lab.ranguard.tech` and `ranguard.tech`. Their DNS
      records went with them (*DNS* > *Records*: 0 records).
   4. `ranguard-azure` > *Routes* > *Add route* > *Published application*: `lab.ranguard.tech`, then `ranguard.tech`
      (subdomain empty), each to `https://127.0.0.1:8444` with *Disable TLS certificate verification*. The DNS
      records are made by Cloudflare. The Access applications are bound to the names, not to a tunnel: unchanged.
   5. On the laptop (administrator prompt): `sc config cloudflared start= disabled` → `ChangeServiceConfig
      SUCCESS`; `ran-lab-laptop` shows *Down*, 0 replicas.
   6. *Notifications* > *Create a notification* > *Availability & performance* > *Tunnel health alert*:
      `ranguard-azure down`, tunnel `ranguard-azure`, notify on *all* (down, degraded and back to healthy),
      e-mail to the student; no other destination.

   **If the token is ever seen anywhere** (a chat, a screenshot, a file): in `ssh ran-admin`, `sudo cloudflared
   service uninstall` and `history -c`; delete the tunnel in Cloudflare (its token dies with it); make a new one
   from step 1 and add the routes again. Done once on 9 Nov, in about five minutes and before any route was on it.

6. **Automation** (done 9 Nov). First, as `ran-lab` in `/opt/ran-lab`: `git fetch origin`, then `git log --oneline
   -1 HEAD` and `git log --oneline -1 origin/production` show the same commit (the first deployment goes to
   `production`); a first backup, `/opt/ran-lab/infra/cloud/backup.sh first`. Then as `ran-admin`: `sudo systemctl
   enable --now ran-deploy.timer ran-backup.timer ran-watchdog.timer` and `systemctl list-timers 'ran-*' --no-pager`
   (three timers). The first deployment runs at once: `journalctl -u ran-deploy --no-pager -n 15` ends
   `deployed <commit>: healthy`.

## 7. Phase F: production tests (TC-64, TC-65)

| Test | How | Result |
|---|---|---|
| Live check | As `ranlab`: `/opt/ran-lab/infra/cloud/verify_live.sh --restart`: services healthy, `/health` and `/health/db`, ClamAV's EICAR test, the database privileges, no public port but SSH, Docker, cloudflared and the three timers starting by themselves, the running commit equal to `production`, a backup from the last 26 hours, and the API and dashboard back after a restart with the data still there | ✅ 9 Nov: `Live check: PASS`, every line PASS; 8,308 audit events before and after the restart |
| Reboot | As the admin: `sudo reboot`; after 4 minutes, as `ranlab`: `verify_live.sh` | ✅ 9 Nov: SSH back about 5 minutes after the reboot; `Live check: PASS` |
| Through the gate | A new private (Incognito) window: `https://lab.ranguard.tech/dashboard/`, an e-mail and its code | ✅ 9 Nov: the lab's sign-in page, served from the server (the laptop's tunnel *Down*). An ordinary window of the same browser first said *That account does not have access*, although the policy allows everyone; cause not found, a new private window worked |
| A merged change goes live by itself | Pull request, merge into `main`; CI on `main` moves `production`; `journalctl -u ran-deploy -f` as `ranlab` | ✅ 9 Nov: PR #105 (DC-55) merged; CI #15 green; the server found `838007f` at 11:16:08 UTC, built (9 s), backed up (`pre-deploy`), replaced `api`, `dashboard`, `jobs` (Nginx restarted with them) and was healthy at 11:16:44: **36 seconds**. The first health probe met Nginx still starting (`curl: (35)`), the next one 5 s later passed |
| `curl -sI https://lab.ranguard.tech/dashboard/` from outside | Laptop on another network or the phone's hotspot | ⏳ `302` to `….cloudflareaccess.com` expected |
| With the laptop switched off | A phone on mobile data opens the address | ✅ 9 Nov evening: the laptop off, the phone on mobile data, the dashboard opened and worked |
| Idle | No visit for 2 hours, then a visit: answers at once (no wake-up); again after 24 hours | ⏳ |
| Every role | Sign-in and every role's pages; an upload and a validation run; *Check a file* with the EICAR test file → blocked by ClamAV; refresh and direct links; *Data quality* > *Department files* (TC-63 on the server) | ⏳ |
| A failed build | A commit that does not build leaves the site up (`BUILD FAILED … the running lab was not touched`) | ✅ 6 Dec: `a57200a` (DC-68) did not build: `BUILD FAILED for a57200a6f0c0: the running lab was not touched`; `verify_live.sh` still passed every line but *deployed* (running `aae278c`, `production` at `a57200a`), and the commit was kept in `~/.ran-deploy/failed`, not tried again. Cause and fix: DC-69 |
| RAN Guard | A tester's report arrives through the web address | ⏳ |

## 8. Phase G: after it works

* **Close SSH to the internet** where the provider allows it: ✅ from the student's own address only (/32), 9 Nov.
* **Monitoring:** ✅ Cloudflare's *Tunnel health alert* for `ranguard-azure` and the Azure budget `budget-ranguard`
  ($90, 80% and 100%), both by e-mail, 9 Nov. Optional: Cloudflare's *Tunnel Creation or Deletion Event*, an
  e-mail if anyone makes or deletes a tunnel in the account.
* **Disk backup** (snapshot): not taken; Azure snapshots cost extra. The daily database backup and the weekly copy
  to the laptop are the backup.
* **Documents:** ✅ DC-56; the threat model (T-64, T-65, DF-21; DF-18 now ends on the server);
  `docs/handover/runbook.md` (section 14) and `web_access.md` (the server instead of the laptop); `README.md`;
  `docs/worklog.md`; F-38 in the security test report; TC-64 and TC-65 in the design spec.

## 9. Running it

| When | What |
|---|---|
| Every change | Branch, pull request (CI runs the tests, Bandit, gitleaks and the image builds), merge into `main`; CI runs again and moves `production` to it; the server deploys `production` within 5 minutes (`journalctl -u ran-deploy`) |
| Every 2 minutes (automatic) | The watchdog restarts a service Docker reports unhealthy, and the API and Nginx after 3 failed `/health` checks; at most 3 restarts per service per hour, then "WATCHDOG GIVES UP" in `journalctl -u ran-watchdog` |
| Every day (automatic) | Database backup on the server, 14 days kept (`/var/backups/ran-lab`) |
| Every week (Sunday) | Copy the latest backup to the laptop, then the offline medium. In `C:\Projects\Beyon-Project-`: `scp "ran-lab:/var/backups/ran-lab/*_<YYYY-MM-DD>_*" backups\server\`, then `certutil -hashfile backups\server\<the .dump> SHA256` equals the number in its `.sha256` file (done first on 9 Nov with the `first` backup: equal) |
| Every month | `sudo reboot` after updates; restore drill on the laptop with the server's backup; the provider's bill shows only what you agreed to |
| Something looks wrong | `sudo systemctl stop cloudflared` on the server ends all web access at once |
| A change to `infra/nginx` deployed, but the old headers still served | Since DC-72 `deploy.sh` recreates the proxy by itself (`Nginx settings changed: recreating the proxy` in `journalctl -u ran-deploy`). Before it, or if that line is missing: as `ranlab`, in `/opt/ran-lab`, `docker compose up -d --force-recreate --no-deps proxy`, then check with `curl -sk -D - -o /dev/null https://127.0.0.1:8443/dashboard/` (F-41) |
| `BUILD FAILED` in `journalctl -u ran-deploy` | Nothing to rescue: the lab keeps running the last good commit. The build runs quietly, so its log shows only the step that failed; to see why, run that step in a throwaway container, e.g. `docker run --rm -v /opt/ran-lab/frontend/dashboard/requirements.txt:/tmp/r.txt:ro python:3.12-slim pip install --no-cache-dir -q -r /tmp/r.txt`. Fix it with a pull request: the new commit is built by itself. The failed commit is kept in `~/.ran-deploy/failed` and not tried again; remove that file only when the cause was passing (6 Dec: DC-69) |
| End of the server (10 Jan 2027) | Copy the last backup to the laptop and restore it there (way back, below); then delete the resource group `rg-ranguard` (the VM, its disk, address and network together), the tunnel `ranguard-azure`, the deploy key on GitHub and the budget; keep the last backup offline |

**Way back at any time** (planned, not run): the laptop's lab was stopped on 9 Nov (`api`, `dashboard`, `jobs`)
and its tunnel disabled; its database is the state of that evening. To move back: as `ran-admin`, `sudo
systemctl stop cloudflared`; copy the newest server backup and its anchor file to the laptop (as every week) and
restore them there (runbook section 7), so that what was written on the server comes back; `docker compose up -d`;
in Cloudflare, the two routes from `ranguard-azure` back to the laptop's tunnel (or a new one); `sc config
cloudflared start= demand` and `sc start cloudflared`. There is no automatic switch between the two: both
running at once would split the data (two databases, two audit chains).

**How the lab stays up, and what is not promised.** The application side recovers by itself: Docker restarts a
container that stops and starts all of them after a reboot (`restart: unless-stopped`); Docker, cloudflared and
the three timers start with the server; the watchdog restarts what runs but no longer answers; logs are rotated
(Docker 3 × 10 MB per container, journald). The infrastructure side is the provider's: a host failure or
maintenance takes the lab down until the server is back or rebuilt from a backup. Cloudflare's *Tunnel Health
Alert* e-mails you when the server stops answering. HTTPS is Cloudflare's certificate for `lab.ranguard.tech` and `ranguard.tech`; the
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
| 8 Nov 2026 | **Oracle dropped.** Its stack code, request and plan removed from the repository; the provider-neutral parts kept. The Oracle network (VCN, subnet, gateway; no cost) is still in the tenancy until it is destroyed. Next: assess Azure |
| 9 Nov 2026 | **Azure.** Azure for Students: the allowed regions read from its policy; UAE North had no B2als_v2 for the subscription, so Central India. `ranguard-vm` created (section 5); SSH from the student's address only; `setup_server.sh` to `== Done` (deploy key added to the repository, read-only); images built (one SSH disconnection during the build: run again, from the cache) |
| 9 Nov 2026 | **Phase E.** Laptop: restore drill PASS, lab stopped, dump (SHA-256 noted), anchors and row counts copied. Server: secrets and `.env` copied, `ENABLE_DOCS=false`, restore; every check of step 4 passed (33,654 of 33,654 records verified, 47/47). New tunnel `ranguard-azure` with both names; the first one was deleted after its token appeared in a chat (F-38). Laptop's tunnel disabled. Timers on; first deployment of `0fa704d` healthy |
| 9 Nov 2026 | **Phase F.** `verify_live.sh --restart` PASS; `sudo reboot`, then PASS again; the gate passed in a private window; Tunnel health alert and the $90 budget set; the first backup copied to the laptop (SHA-256 equal); DC-55 merged (PR #105) and live on the server 36 s after it was found (`838007f`); in the evening the dashboard worked from the phone with the laptop off. On the laptop, through the phone's hotspot, `ranguard.tech` did not resolve: that network's DNS server timed out on this name only (`google.com` answered, Cloudflare's `1.1.1.1` gave the right addresses); Chrome's *secure DNS* with Cloudflare fixed it on the laptop |
| 6 Dec 2026 | **First failed build on the server.** DC-68 (`a57200a`) stopped at the dashboard's `pip install`; the lab stayed on `aae278c`, healthy. In throwaway containers: pip timed out on PyPI, the TLS handshake timed out with the image's OpenSSL 3.5.9 even on the server's own network, while the server's `curl` (OpenSSL 3.0.13) and full-size pings passed; with P-256 only the handshake passed, and with `Groups = X25519:P-256` the whole `pip install` passed (`PIP-OK`). Fix: DC-69, for both images |
| 8 Dec 2026 | **DC-70 live (the Site map).** PR #130 merged; CI #43 moved `production` to `013605f`; the server deployed it at 09:43 UTC (`deployed 013605fbe95d: healthy`, after one health probe met Nginx still starting), `Live check: PASS`, the database at `0018 (head)` (TC-75 passed). At `ranguard.tech` the map showed the 1,993 published sites on OpenStreetMap's streets, and a tile's Referer was `https://ranguard.tech/` only. The browser's console showed Cloudflare's Web Analytics script blocked by the dashboard's policy (F-40): switched off in Cloudflare the same day; DC-71 adds `no-transform` to the pages. DC-71 (`cfcad03`) deployed `healthy` at 11:28 UTC, but the page kept the old headers: the first change to Nginx alone since 9 Nov, and Nginx had not been restarted (F-41). Proxy recreated by hand, then the new headers served; DC-72 makes `deploy.sh` do it |
