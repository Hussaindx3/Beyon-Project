# Operations runbook

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Part of** | D12 Handover package (`docs/handover/README.md`) |
| **Version** | 1.8 draft, 9 November 2026 (the lab runs on the Azure server: section 14; section 13 updated) · 1.7, 1 November 2026 (*Check a file* on the dashboard, RAN Guard 1.5.0, sections 9 and 11) · 1.6, 31 October 2026 (RAN Guard 1.4.0 on testers' own computers through the web address, section 9) · 1.5, 30 October 2026 (RAN Guard for the browser, section 9; the block list rebuilt into it, section 10) · 1.4, 28 October 2026 (web access through Cloudflare for invited e-mails, section 13) · 1.3, 25 October 2026 (access for invited devices through the private tailnet, section 12) · 1.2, 25 October 2026 (the backup and restore drill, section 7; F-22 and F-23) · 1.1, 25 October 2026 (RAN Guard on the staff computers, the network checks, the link block list) · 1.0, 13 October 2026 |
| **For** | Whoever runs the lab: start it, keep it healthy, back it up and react when a check fails |

The README explains every feature step by step; this runbook is the short operational view. Commands
are for Windows (Command Prompt) in the project folder unless marked otherwise. The lab holds
**synthetic data only**; running it on real data needs the steps in `real_data_guide.md` first.

## 1. What runs where

| Service | Role | Reached at | Holds |
|---|---|---|---|
| `proxy` (Nginx) | HTTPS gateway, rate limit, security headers | `https://127.0.0.1:8443` (`:8080` only redirects) | TLS certificate and key |
| `api` (FastAPI) | Every rule, role, seal and log | Only through the proxy | Application account, token, seal, audit and data keys |
| `dashboard` (Streamlit) | Pages per role, reads only through the API | `https://127.0.0.1:8443/dashboard/` | Nothing secret |
| `jobs` | Hourly integrity check, behaviour analysis, chain anchor, clean-up | No port | Application account, seal, audit and data keys |
| `db` (PostgreSQL 17) | `staging`, `core`, `app`, `audit` | No port: Docker network only | Administrator password |
| `migrate` | Creates and updates tables, then exits (`Exited (0)` is normal) | — | Administrator and application passwords |
| `antivirus` (ClamAV 1.5.4) | Scans every file of *Check a file* (DC-53); updates its signatures four times a day, the only service that reaches the internet | No port: its own network with the API | Nothing secret; its signatures in the `clamav_db` volume |
| Suricata sensor (on demand) | Network intrusion detection after TLS, inside Nginx's network; started by `tools.ids_scan --live`, never by `docker compose up` | No port | Nothing secret; its results stay in `data/suricata` |
| RAN Guard (staff computers) | Scans a file before it opens; checks links; reports blocked files to `POST /guard/reports` | Windows program, per user | A device token, encrypted with DPAPI |
| Tailscale (only while invited devices use the lab) | `tailscale serve` passes HTTPS on the laptop's tailnet address, port 8443, to Nginx on `127.0.0.1:8443`; tailnet only, never Funnel | `https://ran-lab.<tailnet>.ts.net:8443` (invited devices) | Its own certificate (Let's Encrypt), kept by Tailscale |

Volumes: `db_data` (the database), `anchors` (copies of the audit-chain head, outside the database) and `clamav_db` (the antivirus's signatures; safe to lose: the image brings them again).
Secrets: files in the `secrets` folder (ignored by Git), mounted at `/run/secrets`, each container only its own.

## 2. First installation

Follow the README, section "Run the lab": create `.env` from `.env.example`, `python -m app.make_secrets`,
`python -m app.make_cert`, `docker compose up --build -d`, then `python -m app.make_secrets --remove-from-env`.
Then:

```
docker compose exec api python -m app.users create --username admin1 --role Admin --generate
docker compose exec api python -m app.db_checks
```

The first Admin's temporary password is shown once and must be changed at first sign-in (24 hours).
`db_checks` must end with every check passed. **Copy the `secrets` folder to an offline medium now**
(section 7).

## 3. Start, stop, restart

| Task | Command | Note |
|---|---|---|
| Start (or after a reboot) | Start Docker Desktop, wait a minute | Every service restarts by itself (`unless-stopped`) |
| Start by hand | `docker compose up -d` | |
| Status | `docker compose ps` | All `Up` or `healthy`; `migrate` `Exited (0)`; `antivirus` takes a minute or two to load its signatures (`health: starting`), and uses about 1.5 GB of memory |
| Stop | `docker compose stop` | Keeps every container and volume |
| Restart one service | `docker compose restart api` | The proxy follows the API and dashboard by itself |

**Never run `docker compose down -v`**: `-v` deletes the database and the anchors volume. Plain
`docker compose down` removes containers only and is safe.

## 4. Health checks

| Check | How | Healthy |
|---|---|---|
| API and database | `https://127.0.0.1:8443/health` and `/health/db` | `{"status":"ok"}`, `{"database":"ok"}` |
| Scheduled jobs | `docker compose logs --tail 20 jobs` | `job_finished` lines every hour, no `job_failed` |
| Antivirus | `docker compose exec api python -m app.antivirus` | `ClamAV 1.5.4, signatures … of <date within a day>` and `EICAR test file: threat`; the update log: `docker compose logs --tail 20 antivirus` |
| Database privileges | `docker compose exec api python -m app.db_checks` | Every check passed |
| Trusted data | Auditor: `POST /integrity/verify` | `mismatched`, `unsealed`, `missing` all 0 |
| Audit chain | Auditor: `POST /audit/verify-chain` or Security page | `valid: true` |
| Warnings | Auditor: `GET /security/events` | Read and explain every new warning |
| Code and dependencies | `.venv\Scripts\python -m tools.security_scan` | `Overall: PASS` |
| Attack on the read endpoints | `.venv\Scripts\python -m tools.security_scan --skip bandit packages containers hardening gitleaks --zap` (an Auditor account, about 10 minutes) | `[PASS] ZAP`, 0 medium or high |
| Open ports | `.venv\Scripts\python -m tools.exposure_check` | `Exposure check: PASS`; explain any port reported as NEW before saving it |
| Network alerts | `.venv\Scripts\python -m tools.ids_scan --live`, then Enter | The alerts are imported as SB-11 findings; explain each one |
| Backup can be restored | `.venv\Scripts\python -m tools.restore_drill` (section 7) | `Restore drill: PASS` |
| Access for invited devices (when on) | `.venv\Scripts\python -m tools.remote_access_check` (section 12) | `Remote access: PASS` |
| Web access (when on) | `sc query cloudflared`, then `https://lab.ranguard.tech/dashboard/` in a private window (section 13) | `RUNNING`; Cloudflare asks for an e-mail before any lab page |

## 5. Routine

| When | Who | What |
|---|---|---|
| Every day of use | Auditor | Security page: open findings, recent warnings, latest integrity check |
| Every week | Auditor | Triage open security findings (confirmed or false positive, with a note); verify the chain |
| Every month | Engineer | Upload the new export, run validation and anomaly detection, triage findings, publish |
| Every month | Admin | Review accounts: disable leavers and unused accounts, check roles (section 6) |
| Every month | Admin | Backup and restore drill (section 7), `tools.security_scan` and `tools.exposure_check` |
| Every month | IT security | Review the link block list (section 10) and RAN Guard's Blocked files page |
| Every quarter, and after a large change | Admin | ZAP scan (section 4); a live Suricata run with `tools.lab_scenarios` in the lab |
| After every code update | Admin | Section 8, then the full test suite |

## 6. Accounts

* The page **Accounts and devices** (Admin) lists the accounts and changes a role, disables, enables or unlocks
  one, and revokes a RAN Guard computer's token. It never makes or shows a password.
* Create: `docker compose exec api python -m app.users create --username <name> --role "<role>" --temporary`, the
  password generated into the clipboard and pasted when asked (never on the screen); temporary until changed.
  (`POST /admin/users` does the same through the API.)
* *Forgot your password?* (DC-68): the request appears on **Accounts and devices** and on *Home* (Admin). Check it
  is the person, then the reset command below; it closes the request. *Dismiss* one the person did not make.
* Locked after 5 wrong passwords for 15 minutes; an Admin unlocks it on the page.
* Forgotten password: `docker compose exec api python -m app.users reset --username <name>` (a new temporary
  password, pasted the same way; unlocks the account and ends every session). Both commands are written to the
  audit chain as `admin_action ... actor=cli`. (`POST /admin/users/{id}/reset-password` shows a password once.)
* Leaver or unused account: **disable** it first (`POST /admin/users/{id}/disable`). If it will never be needed
  again, the Admin may **ask to delete** it (*Ask to delete*, DC-63): two RAN Engineers approve on **Account
  deletions**, and the second approval deletes it for good. The account's row and name stay, because the audit log
  keeps pointing at the name: a deleted account cannot sign in or be enabled. Its name may be given to a new
  account (DC-66), which has its own ID; the creation names the deleted account's ID in the audit log.
* Separation of duties: an Admin cannot change their own role or disable themselves, and does not approve data.

## 7. Backup and restore

What must be backed up, and where:

| Item | Why | How | Where |
|---|---|---|---|
| `secrets` folder | Without `data_encryption_key` encrypted values can never be read; without the chain and seal keys the log and the records cannot be verified | Copy the folder | Offline (USB), never cloud sync, never Git |
| Database | All data, users, seals and the audit chain | The drill below, or `pg_dump` | Encrypted, offline |
| `anchors` volume | Proves the chain was not cut off | Saved by the drill, or copied by hand | Next to the database backup |

**Every month: the backup and restore drill** (Command Prompt, the lab running):

```
.venv\Scripts\python -m tools.restore_drill
```

It saves the anchor file and then makes the backup in `backups\` (`randb_<date>_<time>.dump`, its
`.sha256` and `chain_anchors_<date>_<time>.jsonl`), and proves it can be used: it restores it into a scratch
database (`ran_restore_check`), compares every table with the lab, reads the copy with the lab's keys
inside the API container (audit chain against the saved anchors, every seal, every encrypted field),
runs the restore command below over the copy, and builds an empty database from zero with the migrations,
as on a new laptop (F-22). Both scratch databases are removed at the end. The live database is only read
and nothing is stopped. It must end with `Restore drill: PASS`; any `[FAIL]` is an incident (section 11).
After a code update, run `docker compose up --build -d` first: the check runs in the new images.

First practised on 25 October 2026 (TC-40): 6.7 MB, 29 tables equal (201,984 rows), 6,684 events and
357 anchors verified, 33,654 of 33,654 trusted records verified, a new database built from zero.

Then copy the three files with a copy of the `secrets` folder to an encrypted offline medium. The dump
holds password hashes and encrypted values: treat it as confidential. `backups/` and `*.dump` are ignored
by Git (F-23); the drill refuses to run if they are not.

By hand, without the drill (Command Prompt, not PowerShell: PowerShell changes binary output). The anchor
file is copied **first**, so no anchor can point at an event the backup does not hold:

```
mkdir backups
docker compose cp api:/anchors/chain_anchors.jsonl backups\chain_anchors_YYYY-MM-DD.jsonl
docker compose exec -T db sh -c "pg_dump -U $POSTGRES_USER -d $POSTGRES_DB -Fc" > backups\randb_YYYY-MM-DD.dump
certutil -hashfile backups\randb_YYYY-MM-DD.dump SHA256
```

Restore, only in an incident (into a lab whose `secrets` folder holds the **same keys** as when the
backup was made; on a new laptop, do the first installation of section 2 with those keys first):

```
certutil -hashfile backups\randb_YYYY-MM-DD.dump SHA256
docker compose stop api jobs dashboard
docker compose exec -T db sh -c "pg_restore -U $POSTGRES_USER -d $POSTGRES_DB --clean --if-exists" < backups\randb_YYYY-MM-DD.dump
docker compose start api jobs dashboard
```

The hash must equal the one saved with the backup. Then run the health checks of section 4. After
restoring an older backup, the anchor file is newer than the restored chain, so `verify-chain` reports
the newest events as missing: that is correct (they were lost with the restore). Record it as an
incident, keep the current anchor file as evidence, and continue with the anchor file saved with the
backup. The drill practises this command on a copy; it was not run on the live lab on purpose, because a
restore replaces every table.

## 8. Updating the code

```
git checkout main
git pull
.venv\Scripts\pip install -r requirements-dev.txt
.venv\Scripts\pip install -e .
docker compose up --build -d
docker compose logs migrate
docker compose ps
.venv\Scripts\python -m pytest -q
```

`migrate` must end `Exited (0)`. A change under `infra/nginx/` needs `docker compose up -d --force-recreate proxy`.
Never use `python -m app.make_secrets --force` on an existing lab: it would replace keys that stored data
depends on (a key is added with `--add-key NAME` only when the README says so).

## 9. RAN Guard on the staff computers

| Task | How |
|---|---|
| Build the installer | `packaging\build_installer.bat` (needs Inno Setup): `build\installer\RAN-Guard-Setup-<version>.exe` |
| Install or update | Run the installer as the user (no administrator rights); a newer version installs over the old one |
| Connect a computer | Admin, on the laptop: `.venv\Scripts\python -m tools.enrol_device <computer-name>` writes its device token to `data\devices\` (or `POST /guard/devices`) and prints the command for that computer: `"RAN Guard.exe" --connect https://lab.ranguard.tech <token file> system cloudflare_access.txt` (a tester's own computer, DC-50, `web_access.md` section 8), then delete both files |
| Stop a computer reporting | Admin: `.venv\Scripts\python -m tools.enrol_device --revoke <token-id>` (or `POST /guard/devices/revoke`) |
| Check a link | Start menu, *Check a link (RAN Guard)*: the link is judged, never opened |
| Check a file without RAN Guard | Dashboard, *Check a file* (every role): the same checks on the server, with ClamAV in place of Windows Defender; the file is deleted after the check, its name never sent (DC-51, DC-53) |
| Log | `%LOCALAPPDATA%\RANGuard\guard.log` (verdicts and reports, never a token or a link) |
| Remove | Settings > Apps > RAN Guard > Uninstall: no `Run` entry, program folder or log is left |

In a company: install it per machine through the software distribution, sign `RAN Guard.exe` with the
company's code-signing certificate, and turn it on for Office, PDF and ZIP files by policy
(`security_test_report.md`, recommendation 7).

**RAN Guard for the browser** (`extension/`, DC-49): on the lab laptop it is loaded by hand (*Load unpacked* in `chrome://extensions` and `edge://extensions`). On company computers it would be installed by IT through the browsers' policy (*ExtensionInstallForcelist*), after Information Security approves it, so a person cannot remove or switch it off (planned, not done). After a change to the extension's files, press its reload button.

## 10. Network checks and the link block list

* **Only the lab's own address** (`127.0.0.1`) is ever scanned, captured or tested. A company network is
  scanned or monitored only with the written approval of Information security.
* **Exposure check:** `tools.exposure_check` compares every open port with the design. A port reported as
  NEW is explained (which program, why) before it is saved as known.
* **Suricata:** `tools.ids_scan --update` refreshes the ET Open rules (internet needed); `tools.ids_scan --live`
  watches until Enter and imports the alerts; `docker compose exec api python -m app.ids_import live` imports
  again by hand (a second import adds nothing). The lab's own rules are `infra/suricata/ran-lab.rules`.
* **Link block list:** `backend/quality/link_blocklist.txt`, one name per line, its subdomains blocked too. Add
  names from the phishing reports through a pull request (a change is reviewed and versioned like code); the
  API and RAN Guard read it, so rebuild both after a change, and run `python -m tools.build_extension` so the
  browser extension gets it too (then reload the extension).

## 11. When something goes wrong

| Symptom | Likely cause | What to do |
|---|---|---|
| `verify-chain` says `anchor_file_damaged` with a line number | The laptop stopped while an anchor was written (F-13) | Keep a copy of the anchor file and its SHA-256 as evidence; remove only that line; verify again. Procedure: `security_test_report.md` 7.9 |
| `verify-chain` says `hash_mismatch`, `link_broken` or `truncated` | Events changed, removed or cut off | Treat as an incident: do not repair; copy the anchor file and a database backup as evidence; tell the supervisor; find the first bad event with `GET /audit/events` |
| `GET /integrity/alerts` shows `mismatch`, `unsealed` or `missing` | Trusted data changed outside the API | Incident: find who had database access at that time (audit log, host logs); restore the record through a correction or from backup; never re-seal a changed record by hand |
| Security finding SB-01, SB-02 or SB-03 | Password guessing, spraying or repeated lockouts | Check the source; reset the account if it may be compromised; Auditor triages with a note |
| SB-05 or SB-06 | Someone tried to approve their own change, or two people approve each other | Talk to both; Auditor triages; review the corrections involved |
| SB-10 | Many exports in a short time | Ask the user why; exports are masked, but bulk extraction must have a reason |
| Sheet check shows SG-04 or SG-05 | A link that must not be opened, or one to check first (the system never opened it) | Do not click it; ask who put it in the sheet; for SG-04 remove the link and report it to IT security |
| SB-11 | Suricata saw an attack pattern on the network (password guessing, documentation requested, path or port scan) | Compare with the audit log at the same time; the address shown is Nginx's, so find the client in Nginx's log (`docker compose logs proxy`); the Auditor triages with a note |
| Blocked files page shows `Link that must not be opened` | RAN Guard found a dangerous link inside a file on a staff computer | Ask the user where the file came from; report the sender to IT security; never open the link to check it |
| A computer's blocked files do not reach the dashboard | The server was not reachable, or the device token was revoked | `guard.log` shows `report sent=… waiting=…`; waiting reports are sent later by themselves; a revoked computer must be connected again |
| `exposure_check` FAILS with a NEW port | A program opened a port, or a lab service is published by mistake | Find the program (`netstat -ano`, Task Manager); close or explain it; never publish 5432, 8000, 8501 or 2375 |
| `restore_drill` ends with `Restore drill: FAIL` | The backup, the keys or the migrations do not work; the `[FAIL]` line says which | Keep the files and the output; keep the older backups. A `[FAIL]` on the audit chain or the records means this `secrets` folder does not hold the keys the data was written with: find the right copy before anything else. A failed migration means a new laptop could not be installed (F-22). The scratch databases are removed even after a failure |
| `ids_scan --live` says Suricata stopped before it started | A sensor of an earlier run still exists, or the lab is not running | The tool removes an old sensor by itself; start the lab (`docker compose up -d`) and try again |
| Every page answers 502 or 503 | API or dashboard restarting after a rebuild | Wait 30 seconds; `docker compose ps`; if it stays, `docker compose restart proxy` |
| Sign-in answers 429 | Rate limit (10 per minute) | Wait one minute |
| *Check a file* says BLOCKED with `scan_failed` | The check could not finish within its limits (60 s, 1 GB): a file built to stop scanners, or the API was overloaded | Treat the file as blocked; `docker compose logs api` shows `file_checked … reasons=scan_failed`; ask IT security to look at the file |
| *Check a file* says WARNING with *The antivirus (ClamAV) could not be reached* | `antivirus` still loading its signatures after a start, stopped, or restarted after running out of memory | `docker compose ps antivirus`; wait until it is `healthy` and check the file again; `docker compose logs --tail 50 antivirus`; if it restarts again and again, give Docker Desktop more memory (it needs about 3 GB while an update loads) |
| The antivirus's signatures are more than a day old | freshclam cannot reach the internet (no connection, or a network that blocks it); or, after the first start, freshclam updated them while clamd was still loading (TC-61) | `docker compose logs antivirus | findstr /i "daily error"`: `ERROR` lines mean no connection (the old signatures keep working; never give `antivirus` another network to fix it); `daily.cld updated` means clamd has not loaded them yet: `docker compose restart antivirus` |
| *Check a file* answers 503 (*try again in a minute*) or 429 | Two checks already running, or more than ten a minute in one session | Wait a minute |
| Upload or sheet check answers 413, 415 or 422 | File too large, wrong type, macros, or too much work | The message says which; never weaken the limit to make a file pass |
| A container keeps restarting | Missing or wrong secret, full disk | `docker compose logs <service>`; check free disk space; never paste a secret into a ticket |

Every incident goes into the work log with what happened, the evidence kept and what changed.

## 12. Access for invited devices

Invited people reach the lab from their own computers through Tailscale, a private network only invited
devices join; Docker still publishes Nginx on `127.0.0.1` only. Set-up, the tailnet policy, inviting a
person, RAN Guard on their computer and ending access: `remote_access.md`. In short:

| Task | Command |
|---|---|
| Turn on | `tailscale serve --bg --https=8443 https+insecure://localhost:8443` |
| Check (every time) | `.venv\Scripts\python -m tools.remote_access_check`: `Remote access: PASS` |
| Turn off at once | `tailscale serve reset` |
| Never | `tailscale funnel` (the internet), or a Docker port on anything but `127.0.0.1` |

## 13. Web access through Cloudflare

Visitors reach the dashboard at `https://lab.ranguard.tech/dashboard/` (or `https://ranguard.tech/dashboard/`):
Cloudflare Access sends a code to the e-mail typed (policy *Any e-mail (approved 29 Oct)*), then the lab's own
sign-in appears. Since 9 November 2026 `cloudflared` runs on the Azure server (tunnel `ranguard-azure`) and dials
out to Cloudflare, so no web port is opened; the laptop's tunnel is disabled. Set-up, inviting and removing a
person, checks and ending access: `web_access.md`. In short (`ssh ran-admin`):

| Task | Command |
|---|---|
| Is it on? | `systemctl is-active cloudflared`: `active`; the tunnel *Healthy* in Cloudflare |
| Turn off at once | `sudo systemctl stop cloudflared` (visitors then get Cloudflare error 1033); on again: `sudo systemctl start cloudflared` |
| Never | `systemctl status cloudflared` on a screen you copy (it shows the tunnel's token, F-38); the laptop's tunnel and the server's running at once; the tunnel on the company or Polytechnic network without written approval |

## 14. The lab on the Azure server (since 9 November 2026)

The lab runs day and night on one Azure VM, `ranguard-vm` (Central India, Ubuntu 24.04), in `/opt/ran-lab`, with
the same `docker-compose.yml` as on the laptop. The laptop's lab is stopped and is the way back. Set-up, the move,
the tests and the way back: `DEPLOYMENT.md`.

| Account (from the laptop) | For | Never |
|---|---|---|
| `ssh ran-lab` (`ranlab`) | `git`, `docker compose`, `infra/cloud/*.sh`, in `/opt/ran-lab` | `sudo` (it has none, on purpose) |
| `ssh ran-admin` (`ranguard`, the admin) | Every `sudo` command: `systemctl`, `reboot`, `cloudflared` | Editing files in `/opt/ran-lab`: code comes only from GitHub |

| When | What | Expected |
|---|---|---|
| By itself, every 5 minutes | `ran-deploy`: a new commit of `production` (main after CI passed) is built and deployed, after a `pre-deploy` backup | `journalctl -u ran-deploy --no-pager -n 5`: `deployed <commit>: healthy` |
| By itself, every 2 minutes | `ran-watchdog` restarts what no longer answers | `journalctl -u ran-watchdog` has no `WATCHDOG GIVES UP` |
| By itself, 02:00 Bahrain time | `ran-backup`: a database backup, 14 days kept in `/var/backups/ran-lab` | A new `randb_..._daily.dump` |
| Any time | `cd /opt/ran-lab && infra/cloud/verify_live.sh` (`--restart` also restarts the API and dashboard) | `Live check: PASS` |
| Every Sunday | On the laptop, in `C:\Projects\Beyon-Project-`: `scp "ran-lab:/var/backups/ran-lab/*_<YYYY-MM-DD>_*" backups\server\`, then `certutil -hashfile backups\server\<the .dump> SHA256` | The same number as in its `.sha256` file. The copy is confidential (password hashes, encrypted values): never on a drive, GitHub or a chat |
| Every month | `ssh ran-admin`, `sudo reboot`, then `verify_live.sh` after 4 minutes; restore drill on the laptop with the server's backup | `Live check: PASS` (done 9 Nov) |
| SSH refused | The phone hotspot's address changed (SSH is open to one address only): Azure portal > `ranguard-vm` > *Networking* > the SSH rule > *Source IP addresses*: the new address from `curl -4 ifconfig.me` | `ssh ran-lab` answers again |

The login message offers a new Ubuntu release (`do-release-upgrade`): not during the project. Security updates
install by themselves (`unattended-upgrades`). Budget: Azure *Cost Management* > *Budgets* > `budget-ranguard`
($90, e-mail at 80% and 100%). If Cloudflare's health alert arrives: `ssh ran-lab`, `verify_live.sh`, then
section 11.
