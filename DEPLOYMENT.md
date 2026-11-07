# Deployment: the lab on Oracle Cloud Always Free (24/7, $0)

| | |
|---|---|
| **Status** | **Phase A done; waiting for phase B (approval).** No Oracle account, no server, no data moved. Progress log: section 12. Record each step in `docs/worklog.md` only when it is run and seen. |
| **Chosen because** | The only $0 option found that stays on 24/7 and runs the whole lab, ClamAV included (`HOSTING_OPTIONS.md`; the Render path there is the fallback). |
| **Gates** | 1. Your approval of the code changes in phase A. 2. The written OK of Information Security naming Oracle and the region (phase B). No real data moves before both. |

## 1. Architecture

```
browser ──HTTPS──► Cloudflare Access (unchanged: invited e-mails, one-time PIN)
                     ▼
                   Cloudflare Tunnel "ran-lab-oracle" ◄── cloudflared on the VM (dials out, no inbound port)
                     ▼
 Oracle VM         Nginx on 127.0.0.1:8444 (the tunnel's door: dashboard and /guard/reports only)
 A1 Flex (ARM)       ▼
 1 OCPU, 6 GB      dashboard · api · jobs · antivirus (ClamAV) · db (PostgreSQL 17) · anchors volume · secrets/
 Ubuntu 24.04        (the same docker-compose.yml as the laptop: internal networks, read-only containers)
                     ▲
 GitHub production ──┘ every 5 minutes the VM pulls "production" (main after CI passed), builds, then replaces
```

The same lab as on the laptop: the database stays on Docker's internal network and **never reaches the
internet**; Nginx stays on `127.0.0.1` (SR-08); ClamAV stays. The VM accepts SSH only (keys only); the web goes
through the tunnel.

## 2. Cost and the rules that keep it at $0

| Always Free allowance (home region only) | This plan uses |
|---|---|
| Ampere A1: 1,500 OCPU-hours and 9,000 GB-hours a month (2 OCPUs and 12 GB in all) | **1 OCPU, 6 GB**, all month (744 OCPU-hours, 4,464 GB-hours) |
| 200 GB of boot and block volumes; 5 volume backups | 50 GB boot volume; up to 4 backups |
| 10 TB outbound data a month | a few GB at most |
| Monitoring and 1,000 e-mail notifications a month | a few alarms |
| Bastion | free (optional, phase G) |

**Rules:**
1. A card is asked for at sign-up for identity: Oracle authorises **$1**, then reverses it, and says the card
   "will not be charged unless you upgrade your account".
2. **Never choose "Upgrade" / Pay As You Go**, even when the console suggests it (for example after an "out of host
   capacity" error). Without an upgrade nothing can be charged.
3. Create only Always Free resources: the A1 shape within the limits above, and **no NAT gateway** (not listed as
   Always Free). The VCN wizard's "with Internet Connectivity" option adds one, so the VCN is made by hand (phase D).
4. After the 30-day trial ends, anything that is not Always Free is removed by Oracle: nothing in this plan relies on it.
5. The domain `ranguard.tech` stays a cost you already carry (Porkbun); check its expiry date.

**Recurring cost, everything included:**

| Item | Plan | Monthly cost | Could it ever charge? |
|---|---|---|---|
| Oracle VM, disk, traffic, backups, Bastion, monitoring | Always Free (above) | **$0** | Only after an upgrade to Pay As You Go, which is never done |
| Cloudflare: DNS, Access (one-time PIN), Tunnel, HTTPS certificate | Free plan, already in use | **$0** | Only if a paid plan is chosen |
| GitHub: private repository, Actions CI | Free plan: 2,000 Actions minutes a month for private repositories | **$0** | A CI run takes about 10 minutes, so roughly 200 runs a month fit. Without a payment method, extra runs are refused, not billed |
| Domain `ranguard.tech` | Porkbun, yearly | already paid; renewal as today | Yes, the yearly renewal you already carry |
| **Total new recurring cost** | | **$0** | |

## 3. Risks and how each is handled

| Risk | Handling |
|---|---|
| **Idle reclaim.** Oracle "may reclaim" an Always Free VM whose CPU (95th percentile), network **and** memory are all below 20% for 7 days. CPU and network will be low; memory decides | The VM is sized to the lab: **6 GB**. The lab uses about 1.3 GB today, plus the system, so about **28%** of memory. (On 12 GB it would be about 14%: idle.) Checked weekly in Monitoring, with an alarm below 22% (phase G). This is sizing, not artificial traffic |
| What "reclaimed" means is not stated (stopped or deleted) | Backups leave the VM: a daily database backup on the VM, **a weekly copy on the laptop**, and boot volume backups |
| "Out of host capacity" when creating the VM | Try the region's other options later; never upgrade to get round it |
| No SLA; one home region, chosen at sign-up and permanent | Accepted for a pilot; choose the region with Information Security (phase B) |
| Oracle runs the host: keys and data on its machine | As on the laptop, now at a provider; synthetic data only; in the approval request |
| Oracle's acceptable-use terms could not be read here (the page refused automated access) | Read them in a browser before sign-up (phase C) |
| UFW can stop an Oracle Ubuntu VM from booting | Not used: Oracle's own firewall rules (SSH only) and the security list stay (phase A2) |

## 4. Phase A: on the laptop, no account (code changes wait for your approval)

| # | Change | Why | Check |
|---|---|---|---|
| A1 | `docker-compose.yml`: `clamav/clamav:1.5.4` → `clamav/clamav:1.5.4-debian` | The current tag is x86 only; the Debian one is published for x86 **and ARM** (checked with `docker manifest inspect`) | On the laptop: antivirus `healthy`, `docker compose exec api python -m app.antivirus` says `EICAR test file: threat`; tmpfs folders and volume still right |
| A2 | `infra/cloud/setup_server.sh`: accept ARM (`arm64`) as well as x86; Docker's package source for the machine's own architecture; **no UFW on Oracle** (keep Oracle's firewall); its tests in `tests/test_cloud_hosting.py` updated | Written for an x86 Hetzner server with UFW | `pytest` |
| A3 | Build the lab's images for ARM on the laptop: `docker buildx build --platform linux/arm64` for `backend` and `frontend/dashboard` | Proves every Python package installs on ARM before any account exists | Both builds succeed |
| A4 | The Render-path code (phase 1 of `HOSTING_OPTIONS.md`) is kept on a branch of its own as the fallback, not merged | Not needed on Oracle | — |

Everything else in `infra/cloud/` is reused unchanged: `deploy.sh` (pull, build, back up, replace; a failed
build changes nothing), `backup.sh` (anchors first, then `pg_dump`), the systemd units and `row_counts.sql`.
They are tested (`tests/test_cloud_hosting.py`) and do not depend on the processor.

**Check before phase B:** `pytest` and `tools.security_scan` PASS; A1 to A3 checks seen.

### Phase A results (7 November 2026, on the laptop; not yet committed)

| # | Done | Seen |
|---|---|---|
| A1 | `docker-compose.yml` now uses `clamav/clamav:1.5.4-debian`; the laptop's `antivirus` container was recreated with it (same `clamav_db` volume) | `healthy` within a minute; `app.antivirus`: `ClamAV 1.5.4, signatures 28175` and `EICAR test file: threat (Known malware: Eicar-Test-Signature)`; about 1.0 GB of memory; no error in its log |
| A2 | `infra/cloud/setup_server.sh`: x86 or ARM; Docker's packages for the machine's own architecture; on Oracle (`cloud-id` = `oracle`, or the chassis tag `OracleCloud.com`) Oracle's firewall is **kept and checked** (SSH accepted, the rest refused) and UFW is never enabled; elsewhere UFW as before; the lab account gets only plain SSH keys (Oracle's root file holds a "login as ubuntu" line, left out); run with `sudo` from the `ubuntu` account | `tests/test_cloud_hosting.py`: 21 passed on Linux, including the firewall step run for real with stand-ins for an Oracle instance (rules present: kept; a rule missing: stops; elsewhere: UFW SSH only) |
| A3 | Every Python package of the API and the dashboard looked up for **ARM (aarch64), Python 3.12** with `pip download --only-binary` | All found as ready-made ARM wheels (psycopg, cryptography, argon2, pydantic-core, yara-python, numpy, pandas, pyarrow, pillow and the rest); `oletools` and its helpers are pure Python. The base images and `clamav/clamav:1.5.4-debian` are published for ARM. **Not done:** a full ARM image build, which needs ARM emulation turned on in Docker Desktop (a privileged container); the first `docker compose build` on the VM (phase D) does it for real |
| A4 | The Oracle changes were tested **without** the Render code, in a throw-away copy of the last commit | 758 passed, 17 skipped |

Also: `pytest` 794 passed, 17 skipped (the Linux-only tests, run in a container); `tools.security_scan` PASS.

**Committing (you).** `backend/app/file_scan.py`, already committed, imports `backend/app/antivirus.py`, which is
not committed yet: commit it with its test first. Then the two groups go on two branches:

```
git add backend/app/antivirus.py tests/test_antivirus.py
git commit -m "ClamAV client for Check a file (DC-53) and its tests"
git switch -c cloud-oracle
git add docker-compose.yml DEPLOYMENT.md HOSTING_OPTIONS.md infra/cloud tests/test_cloud_hosting.py
git commit -m "Oracle Cloud Always Free plan; ClamAV image for x86 and ARM; server set-up for ARM and Oracle's firewall"
git switch -c cloud-render-fallback
git status
git add -A
git commit -m "Fallback: the lab on Render Free and Neon Free (on demand, no ClamAV)"
git switch cloud-oracle
```

Before `git add -A`, `git status` must list only the Render files (`backend/app/access_gate.py`,
`backend/app/anchor_store.py`, `infra/render/`, `render.yaml`, `tools/cloud_db.py`, `tools/cloud_fit_test.py`,
`tests/test_cloud_free.py` and the changed `config.py`, `db.py`, `audit.py`, `main.py`, `permissions.py`,
`logic.py`, `views.py`, `security_scan.py`). These branches start from `tab-sign-in`, so they also carry its
commit "one sign-in per tab" until that is merged into `main`.

## 5. Phase B: approval (Information Security and supervisor)

A short addition to the web-access request of 28 October: *the lab moves from the laptop to an Oracle Cloud
Always Free VM in `<region: UAE East (Dubai), UAE Central (Abu Dhabi), Saudi Arabia West (Jeddah) or Saudi
Arabia Central (Riyadh)>`, so it is available without the laptop; synthetic data only; the same Cloudflare Access
gate and the lab's own sign-in; the database never on the internet; no inbound port except SSH with keys; keys
stay on the VM and in the offline copy, never in GitHub; ClamAV kept; daily backups, weekly copy off the VM; stop
switch: `systemctl stop cloudflared` on the VM or delete the tunnel; end of pilot 31 December 2026, when the VM,
its backups, the tunnel and the deploy key are deleted.* Record the date, who approved and any conditions here.

| Decision | |
|---|---|
| Approved | **Yes**, reported by the student on 7 November 2026 |
| Region | **UAE East (Dubai)**, `me-dubai-1` |
| Approved by, date of the written approval, conditions | *to be copied from the written approval (the approval itself is not kept in the repository)* |

## 6. Phase C: the Oracle account (you, about 20 minutes)

0. **Only once the region is known** (from the approval): the home region is fixed at sign-up.
1. Read Oracle's acceptable-use and Free Tier terms. If they forbid this use, stop.
2. Sign up at oracle.com/cloud/free with your own e-mail; **home region** as approved (it cannot be changed).
   Phone number and card for identity ($1 authorised, then reversed).
3. Turn on multi-factor authentication for your user.
4. *Billing & Cost Management*: the account shows the Free Tier. If a **budget** with an alert at $1 can be made,
   make one (an alert by e-mail if anything ever costs money).
5. Never press Upgrade.

## 7. Phase D: the VM (about 30 minutes)

0. **SSH key on the laptop** (none yet on 7 Nov; once, Command Prompt), with a passphrase:
   `ssh-keygen -t ed25519 -C "ran-lab admin"`. Only the `.pub` file is ever pasted anywhere; the private file
   `%USERPROFILE%\.ssh\id_ed25519` never leaves the laptop. Once the VM exists (step 2), add these lines to
   `%USERPROFILE%\.ssh\config` (`VM_ADDRESS`: its public IP), so that `ssh ran-admin` and `ssh ran-lab` replace the
   long commands below:
   ```
   Host ran-admin
       HostName VM_ADDRESS
       User ubuntu
       IdentityFile ~/.ssh/id_ed25519
   Host ran-lab
       HostName VM_ADDRESS
       User ranlab
       IdentityFile ~/.ssh/id_ed25519
   ```
   `ubuntu` is Oracle's admin account (it has `sudo`); `ranlab` runs the lab (Docker, no `sudo`). Root cannot log in.
**Steps 1 and 2 in one go (recommended):** the Resource Manager stack in `infra/oracle/` creates exactly the network
and VM below, from your SSH public key only (`infra/oracle/README.md`, about 10 minutes; validated with Terraform
against Oracle's provider on 7 Nov). The console steps stay as the way by hand:

1. **Network:** *Networking > Virtual cloud networks > Create VCN* (not the wizard): one VCN, one **public**
   subnet, an **internet gateway**, a route to it, **no NAT gateway**. Security list ingress: **TCP 22 only**
   (from your home address if it is fixed, otherwise from anywhere: keys only). Remove anything else.
2. **Instance:** *Compute > Instances > Create*: image **Ubuntu 24.04** (not Minimal), shape
   **VM.Standard.A1.Flex, 1 OCPU, 6 GB**, boot volume 50 GB, the public subnet, a public IPv4 address, your SSH
   public key (`%USERPROFILE%\.ssh\id_ed25519.pub`). If "out of host capacity": try again later.
3. **Set-up** (laptop, Command Prompt, in `C:\Projects\Beyon-Project-`; the login user on Oracle's Ubuntu is `ubuntu`):
   ```
   scp infra\cloud\setup_server.sh ubuntu@VM:/home/ubuntu/
   ssh ubuntu@VM sudo bash /home/ubuntu/setup_server.sh
   ```
   The first run stops at the GitHub deploy key: add it (read-only) and run the second line again; it ends
   with `== Done`. It installs updates, a 2 GB swap file, SSH keys only, Docker, cloudflared, the `ranlab`
   account, the clone in `/opt/ran-lab` and the systemd units (not enabled).
4. **Checks.** As `ubuntu@VM`: `sudo iptables -S INPUT` (SSH accepted, the rest refused); `free -h` (6 GB and
   2 GB of swap). As `ranlab@VM`: `docker run --rm alpine:3 wget -q --spider https://github.com && echo ok`
   (containers reach the internet through Oracle's firewall rules: ClamAV's updates and the builds need it). In
   the console, the instance's *Metrics* show memory (the Oracle Cloud Agent's monitoring plugin is on). Then
   build once, without any secret, to see the ARM build work: `cd /opt/ran-lab && docker compose build` (about 10
   to 20 minutes on 1 OCPU; warnings that `POSTGRES_DB` is not set are expected until `.env` arrives in phase E,
   checked on 7 Nov). Nothing on the VM is ever edited by hand: code arrives only from GitHub.

## 8. Phase E: move the lab (one evening; the laptop's lab is the way back)

Not run yet anywhere: the exact commands, in order. `VM` is the VM's public address. You type every command that
touches the secrets, the dump or `.env`.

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
ssh ranlab@VM "mkdir -m 700 move"
scp .env ranlab@VM:/opt/ran-lab/.env
scp secrets\postgres_password secrets\app_db_password secrets\jwt_secret secrets\record_hmac_key secrets\audit_chain_key secrets\data_encryption_key secrets\tls_cert secrets\tls_key ranlab@VM:/opt/ran-lab/secrets/
scp backups\move\* ranlab@VM:move/
```

**3. VM** (`ssh ranlab@VM`):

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
folder: the containers' own users must read the file they are given; nobody else on the VM can reach the folder.

**4. Checks, all before the web address moves** (VM, in `/opt/ran-lab`):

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
5. **Web address:** delete the route from the laptop's tunnel; create the tunnel `ran-lab-oracle`, install its
   connector on the VM (`sudo cloudflared service install <token>`, pasted in the SSH session only); route
   `lab.ranguard.tech` → `https://127.0.0.1:8444`, *No TLS Verify*; Cloudflare's *Tunnel Health Alert* by e-mail.
   On the laptop: `sc config cloudflared start= disabled`.
6. **Automation:** `sudo systemctl enable --now ran-deploy.timer ran-backup.timer ran-watchdog.timer`; a first
   backup by hand (`sudo -u ranlab /opt/ran-lab/infra/cloud/backup.sh first`).

## 9. Phase F: production tests (record each as a TC-)

* **On the VM, as `ranlab`:** `/opt/ran-lab/infra/cloud/verify_live.sh --restart` must end `Live check: PASS`:
  services healthy, `/health` and `/health/db`, ClamAV's EICAR test, the database privileges, no public port but
  SSH, Docker, cloudflared and the three timers starting by themselves, the running commit equal to `production`,
  a backup from the last 26 hours, and the API and dashboard back after a restart with the data still there.
  Run it again after `sudo reboot` (as `ubuntu`) and a few minutes' wait.
* **From outside, laptop on another network or phone hotspot:** `curl -sI https://lab.ranguard.tech/dashboard/`
  answers `302` to `….cloudflareaccess.com` (the gate is in front; HTTPS by Cloudflare's certificate).
* **With the laptop switched off**: a phone on mobile data opens `https://lab.ranguard.tech/dashboard/`.
* **Idle requirement:** no visit for 2 hours, then a visit: the dashboard answers at once (no wake-up). Again after 24 hours.
* Sign-in and every role's pages; an upload and a validation run; *Check a file* with the EICAR test file →
  blocked by ClamAV; refresh and direct links.
* `sudo reboot` the VM: everything returns by itself (`restart: unless-stopped`, cloudflared as a service).
* A small commit merged into `main` is live within 5 minutes; a failed build leaves the site up.
* A RAN Guard tester's report arrives.

## 10. Phase G: after it works

* **Close SSH to the internet:** remove the port 22 rule from the security list and use Oracle's **Bastion**
  (free; needs the Oracle Cloud Agent's Bastion plugin) when the VM must be reached.
* **Monitoring:** alarms by e-mail when memory use stays below 22% (idle-reclaim risk) and when the instance stops.
* **Boot volume backup** once a month (at most 4 kept; the Always Free limit is 5).
* **Documents:** a DC- entry; the threat model (the provider's access, the deploy path from `main` through CI to `production`, idle reclaim,
  SSH while open); `docs/handover/runbook.md` and `web_access.md` (the VM instead of the laptop); `README.md`;
  `docs/worklog.md`.

## 11. Running it

| When | What |
|---|---|
| Every change | Branch, pull request (CI runs the tests, Bandit, gitleaks and the image builds), merge into `main`; CI runs again and moves `production` to it; the VM deploys `production` within 5 minutes (`journalctl -u ran-deploy`) |
| Every 2 minutes (automatic) | The watchdog restarts a service Docker reports unhealthy, and the API and Nginx after 3 failed `/health` checks; at most 3 restarts per service per hour, then "WATCHDOG GIVES UP" in `journalctl -u ran-watchdog` |
| Every day (automatic) | Database backup on the VM, 14 days kept (`/var/backups/ran-lab`) |
| Every week | Copy the latest backup to the laptop (`scp`), then the offline medium; look at the memory metric |
| Every month | `sudo reboot` after updates; restore drill on the laptop with the VM's backup; boot volume backup |
| Something looks wrong | `sudo systemctl stop cloudflared` on the VM ends all web access at once |
| End of pilot (31 Dec 2026) | Delete the tunnel and route, the VM and its boot volume backups, the deploy key on GitHub; keep the last backup offline |

**Way back at any time:** the laptop's lab is never changed. Disabling the VM's tunnel and re-enabling the laptop's
puts everything back. Rows written on the VM would then need copying back.

**How the lab stays up, and what is not promised.** The application side recovers by itself: Docker restarts a
container that stops and starts all of them after a reboot (`restart: unless-stopped`); Docker, cloudflared and
the three timers start with the VM; the watchdog restarts what runs but no longer answers; logs are rotated
(Docker 3 × 10 MB per container, journald). The infrastructure side is Oracle's and has no service level on the
free tier: a host failure, maintenance or an idle reclaim takes the lab down until the VM is back or rebuilt from a
backup. Cloudflare's *Tunnel Health Alert* e-mails you when the VM stops answering. HTTPS is Cloudflare's
certificate for `lab.ranguard.tech`; the tunnel is a permanent, named connector run as a system service, not a
temporary tunnel.

**Rolling back a bad release** (`ssh ranlab@VM`, in `/opt/ran-lab`): find the last good commit with
`git log --oneline -5 origin/production`, then `git checkout --detach <commit>` and `docker compose up -d --build`.
If that release changed the database, restore the `pre-deploy` backup taken just before it (runbook section 7).
Then revert the bad commit on GitHub with a pull request: CI promotes the revert and the timer deploys it.

## 12. Progress log

| Date | Done |
|---|---|
| 7 Nov 2026 | Plan chosen (Oracle Always Free); phase A done and merged (PR #97); Information Security request drafted (PR #98, merged; not sent yet) |
| 7 Nov 2026 | CI (tests, Bandit, gitleaks, image builds) and the `production` branch; the server's self-healing watchdog |
| 7 Nov 2026 | CI green on GitHub (runs #3, #4); `production` created by CI at `e95ce25`; Render fallback in PR #101 for review |
| 7 Nov 2026 | Oracle stack (`infra/oracle/`, Terraform validated), live check (`verify_live.sh`), server settings template (`server.env.example`) |
| 7 Nov 2026 | Approval reported (UAE East, Dubai). Oracle account `hussainalbehaei`, home region Dubai, Free Tier. Resource Manager stack created: VCN, internet gateway, SSH-only security list, route table and public subnet made; the VM failed twice (17:45 and 19:59 UTC) with "Out of host capacity" (no free Ampere A1 in Dubai at the time) |
| — | **Next: apply the stack again until the VM is created** (Edit > Next > Next > *Run apply* > *Save changes*), then phases D (set-up) to F |

## Sources (Oracle's own documentation, read 7 November 2026)

[Always Free resources](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier_topic-Always_Free_Resources.htm) ·
[Free Tier](https://docs.oracle.com/en-us/iaas/Content/FreeTier/freetier.htm) ·
[payment method and authorisations](https://docs.oracle.com/en-us/iaas/Content/Billing/Tasks/changingpaymentmethod.htm) ·
[regions](https://docs.oracle.com/en-us/iaas/Content/General/Concepts/regions.htm) ·
[compute shapes](https://docs.oracle.com/en-us/iaas/Content/Compute/References/computeshapes.htm) ·
[platform images and firewall](https://docs.oracle.com/en-us/iaas/Content/Compute/References/images.htm) ·
[known issues (UFW)](https://docs.oracle.com/en-us/iaas/Content/Compute/known-issues.htm) ·
[security lists](https://docs.oracle.com/en-us/iaas/Content/Network/Concepts/securitylists.htm) ·
[Bastion](https://docs.oracle.com/en-us/iaas/Content/Bastion/Concepts/bastionoverview.htm) ·
[budgets](https://docs.oracle.com/en-us/iaas/Content/Billing/Concepts/budgetsoverview.htm) ·
ClamAV memory: [ClamAV Docker docs](https://docs.clamav.net/manual/Installing/Docker.html) ·
images for ARM: [clamav/clamav tags](https://hub.docker.com/r/clamav/clamav/tags), and `docker manifest inspect`
on `postgres:17-alpine`, `nginx:1.27-alpine`, `python:3.12-slim`, `clamav/clamav:1.5.4-debian`.
