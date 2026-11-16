# Zero-cost hosting: options, verified terms, and the recommendation

| | |
|---|---|
| **Status** | Research, plan and phase 1 (code and a fit test on the laptop), 7 November 2026. **No account was created, nothing was deployed, no real data was moved, nothing was committed.** |
| **Replaces** | The paid-server plan in `DEPLOYMENT.md` (about €7 a month), rejected on 7 November 2026: hosting must cost nothing. |
| **Decision, 7 November 2026 (later)** | Oracle Cloud Always Free was chosen (24/7, ClamAV kept), with the Render path below as the fallback. |
| **Update, 8 November 2026** | **Oracle dropped**: the VM could not be created in UAE East (Dubai), six attempts, "Out of host capacity" (`DEPLOYMENT.md`, progress log). The provider-neutral server plan stays in `DEPLOYMENT.md`; **Azure is the next provider to assess**; the Render path below stays the on-demand fallback. |
| **Update, 9 November 2026** | **Azure for Students, Central India: live.** One VM (B2als_v2, 4 GiB, ClamAV kept), paid from the student credit (about $49 to 10 January 2027, $90 budget alert); moved, tested and deploying from `production` the same day (`DEPLOYMENT.md`, DC-56). Information Security's written OK for Azure is pending. The Render path stays the fallback |
| **Before going further** | The written OK of Information Security and the supervisor, naming the providers below (section 11). |

## 1. Final recommendation, in short

**Render Free** (one web service holding the whole lab in one container) **+ Neon Free** (two projects: the
database, and a separate store for the audit anchors) **+ the existing Cloudflare Access** in front, at
`lab.ranguard.tech`. **Hosting cost: $0, no card on any provider.**

| Question | Answer |
|---|---|
| Works without the laptop? | **Yes.** The laptop becomes a development machine. |
| Available 24/7? | **No. Available on demand.** It sleeps after 15 minutes without visitors; the next visit wakes it in about **1.5 to 2 minutes** (section 4). |
| Antivirus? | **No ClamAV** in the cloud copy. *Check a file* keeps RAN Guard's checks and says plainly that no antivirus scanned the file. No free replacement is safe for company files (section 6). |
| Data, keys, anchors kept? | **Yes**, with backups taken from the laptop every week (section 7). |
| Can anything charge you? | **Not while no payment method is added anywhere**: every limit reached means suspension or refusal, never a bill (section 8). The one cost outside hosting is the domain renewal you already pay (section 8). |

**Changed since the first version of this report** (after reading the providers' own pages):
* **Supabase is no longer used.** Its free projects pause after 7 days without activity and must be restarted by
  hand, and it has no backups on Free. A second Neon project never pauses for inactivity and needs no special
  certificate. One account fewer.
* **Render's free workspace includes only 5 GB of outbound traffic a month** (not 100 GB), the limit most likely to
  be reached (section 4).
* **No hourly wake-up service is needed**: the scheduled checks run as soon as the lab wakes (section 5).
* **Uploads are capped at 20 MB** in the cloud copy (the lab: 100 MB), because uploads are checked in memory and
  the free service has 512 MB.

## 2. Verified free-tier terms (providers' own pages, read 7 November 2026)

### Render (Hobby workspace, Free web service)

| Item | Term | Source |
|---|---|---|
| Size | 512 MB memory, 0.1 CPU | [compute plans](https://render.com/docs/compute-plans) |
| Sleep | Spins down after **15 minutes** without inbound traffic; waking takes **about one minute** | [free](https://render.com/docs/free) |
| Hours | **750 free instance hours** per workspace per month; spun-down time uses none. Used up: **all free services suspended** until next month | [free](https://render.com/docs/free) |
| Outbound traffic | **5 GB a month** included. Over it **without a payment method**: services spun down until next month (with one: $0.15 per GB) | [outbound bandwidth](https://render.com/docs/outbound-bandwidth) |
| Build minutes | Number shown only in the dashboard. Over it without a payment method: **new builds disabled**, the running version keeps running | [free](https://render.com/docs/free) |
| Disk | Ephemeral: lost on redeploy, restart or spin-down; no persistent disks on Free | [free](https://render.com/docs/free) |
| Restarts | "Render might restart a Free web service at any time"; "Do not use them for production applications" | [free](https://render.com/docs/free) |
| Rollback, logs | Rollback to the two previous deploys; logs kept **7 days** | [free](https://render.com/docs/free), [logging](https://render.com/docs/logging) |
| Custom domain | Supported on Free (2 included); the `onrender.com` address can be disabled (then 404) | [custom domains](https://render.com/docs/custom-domains) |
| Secret files | Mounted at `/etc/secrets/<name>`, 1 MB in all. Free not mentioned either way; if refused, the same values go in environment variables (the code reads both) | [environment variables](https://render.com/docs/configure-environment-variables) |
| Docker | Building from a Dockerfile is documented; nothing excludes it from Free. **To confirm when the service is created** | [docker](https://render.com/docs/docker) |
| Card | Not mentioned for sign-up or free services; a payment method appears only in the overage rules | [free](https://render.com/docs/free) |

### Neon (Free plan)

| Item | Term | Source |
|---|---|---|
| Card | "The Free plan is permanent (not a trial); no credit card required" | [pricing](https://neon.com/pricing) |
| Storage | **1 GB per project** (20 GB in all, 100 projects). Over it: writes that add data fail; nothing is deleted | [plans](https://neon.com/docs/introduction/plans), [Free FAQ](https://neon.com/faqs/free-plan-limits-and-quotas) |
| Compute | **100 CU-hours per project per month**. Used up: compute suspended until next month; "Neon does not bill overages on the Free plan" | [Free FAQ](https://neon.com/faqs/free-plan-limits-and-quotas) |
| Sleep | Compute stops after 5 minutes idle (fixed on Free), restarts in "a few hundred milliseconds" to "a few seconds". **"Neon doesn't pause Free projects for inactivity"** | [scale to zero](https://neon.com/docs/introduction/scale-to-zero), [Free FAQ](https://neon.com/faqs/free-plan-limits-and-quotas) |
| Restore | Point-in-time restore over the last **6 hours**; 1 manual snapshot; **no scheduled backups** on Free | [plans](https://neon.com/docs/introduction/plans), [history window](https://neon.com/docs/introduction/history-window) |
| TLS | Required on every connection; certificates from **Let's Encrypt** (a public authority), so `verify-full` with the system's authorities works | [connect securely](https://neon.com/docs/connect/connect-securely) |
| IP allow list | **Not on Free** (Scale plan) | [IP Allow](https://neon.com/docs/introduction/ip-allow) |
| PostgreSQL | 14 to 18 (17, as the lab). The project's owner is in `neon_superuser`, not a true superuser; whether it may CREATE ROLE is not stated on the pages read: **tried in the phase 3 rehearsal** (the fit test already tried the migrations with an owner that is not a superuser) | [compatibility](https://neon.com/docs/reference/compatibility) |

### Supabase (Free plan): considered, not recommended

500 MB per project, 2 active projects, 5 GB egress; **paused after 1 week of inactivity**, restored by hand from
the dashboard (within a year); **no automatic backups and no point-in-time recovery on Free** (Supabase advises
exporting with its CLI); direct connections IPv6-only (IPv4 through the shared pooler, user `role.projectref`);
`verify-full` needs Supabase's own certificate authority; "you will not be charged while using the Free Plan".
Sources: [pricing](https://supabase.com/pricing), [backups](https://supabase.com/docs/guides/platform/backups),
[pausing and restore](https://supabase.com/docs/guides/platform/upgrading),
[connecting](https://supabase.com/docs/guides/database/connecting-to-postgres),
[SSL](https://supabase.com/docs/guides/platform/ssl-enforcement),
[cost control](https://supabase.com/docs/guides/platform/cost-control).

### Cloudflare (already in use)

Access and the tunnel are set up already (`docs/handover/web_access.md`); this plan adds nothing paid there.
Proxied uploads are limited to **100 MB** on the Free plan ([limits](https://developers.cloudflare.com/workers/platform/limits/)).
The Zero Trust plan page does not state the user limit or whether a card is needed
([plans](https://www.cloudflare.com/plans/zero-trust-services/)): **check under *Billing* that no payment method
or paid seat is on the account.**

### Platforms ruled out (first version of this report, still true)

Netlify (no Python servers), Vercel Hobby (functions only, 4.5 MB requests, daily cron, non-commercial use only),
Hugging Face Docker Spaces (paid PRO plan needed), Render Postgres Free (deleted after 30 days), Fly.io, Koyeb,
Railway, Google Cloud, Oracle and Azure (card or trial credit). Option B, rewriting for Netlify and Vercel, was
rejected: weeks of work, uploads broken, hourly checks lost.

## 3. Architecture

```
browser ─► Cloudflare Access (unchanged: invited e-mails, one-time PIN)
             ▼ lab.ranguard.tech (Cloudflare proxy → custom domain on Render; onrender.com address disabled)
           Render Free web service: ONE container, 512 MB, 0.1 CPU
             Nginx on $PORT: every request needs Cloudflare's signed Access token (checked by the app itself)
             ├─ dashboard (Streamlit)  ├─ API (uvicorn)  └─ scheduled jobs      all on 127.0.0.1
             ▼ TLS verify-full                            ▼ TLS verify-full
           Neon project 1: the lab's database           Neon project 2: audit anchors only
           (ciphertext and seals; never the keys)       (insert-only table, its own account)
```

## 4. Availability: on demand, not 24/7

| Situation | What a visitor sees |
|---|---|
| Someone used it in the last 15 minutes | The dashboard at once |
| Nobody for 15 minutes or more | A wait of **about 1.5 to 2 minutes**: Render's wake-up (about a minute, per Render) plus the lab's own start (29 to 31 s measured at 0.1 CPU, section 10), then the dashboard |
| Render restarts the service (it may, any time) | The same wait, once |
| 750 hours, 5 GB of traffic or Neon's 100 CU-hours used up | **Down until the 1st of next month** (nothing is charged, nothing is deleted) |

**Will the limits be reached?**
* *Hours:* only a service awake all month uses about 744 of the 750 hours. A pilot used a few hours a day uses a fraction.
* *Traffic (the tightest):* a first visit downloads about **2.2 MB** of dashboard files (measured on the lab), and
  the lab marks them "no-store", so every visit fetches them again; pages then add their data. At roughly 3 to
  4 MB a visit, **5 GB is about 1,300 to 1,700 visits a month**: ample for a pilot of a few people, not for a
  department. Letting Cloudflare cache the dashboard's versioned files (`/dashboard/static/`, no user data in
  them) would cut this to the pages' data only: a small change for phase 4.
* *Neon compute:* the app closes idle connections (phase 1), so the database sleeps whenever the lab does.

**Keeping it awake around the clock is not recommended:** it would use about 744 of the 750 hours and most of the
traffic, Render can still restart it at any time, and Render says free services are not for production. If 24/7
is required, the only answer found is a paid server (`DEPLOYMENT.md`).

## 5. Every feature removed or limited in the cloud copy

| Feature in the lab | In the cloud copy | Effect |
|---|---|---|
| **ClamAV on *Check a file*** (DC-53) | **Removed** | Known viruses are not detected there; the page says so (section 6) |
| Available whenever the laptop is on | On demand; 1.5 to 2 minute wake | First visitor waits |
| Scheduled checks every hour | **Only while awake**, and at once on every wake (every job runs at start, as the fit test showed) | A change made while asleep is found on the next wake, not within the hour |
| Uploads up to 100 MB | **20 MB** (`UPLOAD_MAX_MB`) | Larger datasets uploaded on the laptop's lab, or split |
| Database on an internal network with no internet (SR-08) | On the internet with verified TLS and strong passwords; **no IP allow list on Neon Free** | New threat for the threat model |
| Read-only containers, dropped capabilities, separate networks (T-29) | Not configurable on Render; non-root user only | Weaker hardening |
| Each container only its own keys (F-01) | API and jobs share one container and its keys; the dashboard still gets none; the database administrator password stays on the laptop | Slightly weaker key separation |
| Backups: daily on the server plan, monthly restore drill | Neon: 6-hour restore window + 1 snapshot; **weekly backup taken from the laptop** | Up to a week of changes at risk beyond 6 hours |
| Host logs | Render keeps 7 days; the audit chain stays in the database | Shorter evidence window for host logs |
| Tailscale access, Suricata, `exposure_check`, `ids_scan`, `restore_drill` | Laptop only | Not for the cloud copy |
| Dashboard heading font | Not copied (licence) | Normal font |
| API docs and direct API access through the web address | Not served (as the tunnel's door today) | No change |

## 6. Without ClamAV: security implications and alternatives

**What still protects a file checked in the cloud copy.** *Check a file* still runs RAN Guard's checks without
opening the file: real type against the name (programs disguised as documents are blocked), macros (any macro
blocks), DDE and network-share links, ActiveX and embedded objects, programs inside ZIP packages, JavaScript and
launch actions in PDF and RTF, and every link. Most ways a document is turned into an attack are caught by these.
The verdict never claims an antivirus scan, and the page tells people that Windows Defender on their computer
still scans the file.

**What is lost.** Detection of **known** malware by signature: a known trojan in an archive type other than
ZIP (RAR, 7-Zip), a known malicious file that uses none of the techniques above (for example one exploiting a bug
in a viewer), and ClamAV's own heuristics. The risk is a person reading "no risk found by these checks" as "safe".
The wording already avoids that; the threat model must record it (accepted residual risk for a synthetic-data
pilot). The server's own exposure does not grow: files are never opened on it, and ClamAV, which parses hostile
files itself, is gone too.

**Free alternatives looked at:**

| Option | Verdict |
|---|---|
| VirusTotal public API | **No.** Its terms forbid commercial products and business workflows ([public vs premium](https://docs.virustotal.com/reference/public-vs-premium-api)); files are uploaded to a third party, which company files must not be |
| MalwareBazaar (abuse.ch) hash lookup | **Not now.** Only the SHA-256 is sent (the file stays here), but it needs an account key, is free for non-commercial use only ([terms](https://abuse.ch/terms-of-use/)), and finds only exact known samples. Could be weighed later with the supervisor |
| OPSWAT MetaDefender Cloud | **Not assessed:** its terms could not be read; it uploads files to a third party anyway |
| ClamAV in GitHub Actions on demand | **No.** Sends the file to GitHub, takes minutes, uses the free minutes |
| A smaller ClamAV | **No.** It needs 1 GB or more with its signatures; the service has 512 MB |
| YARA rules in the API | Possible later, light on memory, but rule sets and their licences need choosing; not antivirus-grade |
| ClamAV on the laptop's lab | **Yes, as today**: a file that matters can be checked on the laptop's lab, which keeps ClamAV |

**Conclusion:** accept the cloud copy without an antivirus, with the honest wording already in place, and keep
the laptop's lab for full checks. If Information Security requires an antivirus in the cloud copy, the only
answer found is the paid server.

## 7. Data, keys, anchors and uploads: how each is kept

| What | Where it lives | How it is kept safe | Backups |
|---|---|---|---|
| **The database** (users, data, seals, audit chain) | Neon project 1 | TLS `verify-full`; least-privilege `ran_app`; serial numbers encrypted before they leave the API | Neon: 6-hour restore + 1 manual snapshot. **Weekly `pg_dump` from the laptop** (`pg_dump -Fc` inside a `postgres:17-alpine` container, TLS `verify-full`) into `backups\cloud\`, then the offline medium. *Planned:* a `backup` command in `tools/cloud_db.py`, built and tried in phase 3 |
| **Encryption, seal and audit keys** | Render's secret files (or variables), the laptop's `secrets` folder, the offline copy | **Never at Neon**: Neon holds only ciphertext and seals. The same keys as the lab, since the data was written with them | The offline copy of `secrets` (runbook section 7). **Losing the data key loses the serial numbers** (R-S14) |
| **Audit anchors** | Neon project 2, through the `ran_anchor` account: insert and read only; a trigger refuses changes and deletions (`infra/render/anchor_store.sql`) | A separate database and account: someone holding `ran_app` cannot touch them. Someone holding the Neon login could, so **the Neon account needs two-factor authentication** | In the weekly backup; the laptop's anchor file is imported once (`tools.cloud_db anchors-import`) |
| **Dataset uploads** | Rows in the database's staging tables | As the database | As the database |
| **Files checked with *Check a file*** | Nowhere: deleted after the check, by design; the name is never sent | Not stored | Nothing to back up |
| **RAN Guard reports** | Rows in the database | As the database | As the database |
| Anything on Render's disk | Only temporary buffers while a request runs | Lost on restart by design | Nothing to back up |

**Moving the existing data** (phase 3, not done): rehearsal first on a throw-away Neon project; the laptop's lab
is frozen for writes; schema by the migrations from the laptop; rows by a data-only restore; then row counts on
both sides, `restore_check` (chain, every seal, decryption with the keys) and `db_checks`. Nothing on the laptop
is changed or deleted; it stays the way back. Size: 49 MB today against 1 GB per Neon project.

## 8. Can anything be charged?

| Provider | With no payment method on file | Source |
|---|---|---|
| Render | Limits reached: services suspended or builds disabled until next month. Charges exist only for overage **with** a payment method | [free](https://render.com/docs/free), [outbound bandwidth](https://render.com/docs/outbound-bandwidth) |
| Neon | "No credit card required"; "Neon does not bill overages on the Free plan"; limits suspend compute or refuse writes | [pricing](https://neon.com/pricing), [Free FAQ](https://neon.com/faqs/free-plan-limits-and-quotas) |
| Cloudflare | Already in use; Workers stay on their Free plan by default (not needed by this plan) | [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/) |

None of these pages describes moving a free account to a paid plan by itself; upgrading is something you do in
their billing pages. **The rule that makes it certain: never add a payment method to Render or Neon, and if a
sign-up asks for a card, stop there.** With no card on file, there is nothing to charge.

**The one cost outside hosting: the domain.** `ranguard.tech` is already yours (Porkbun, automatic renewal off).
Cloudflare Access needs a domain on Cloudflare, so when it expires the address stops working. **Check its expiry
date at Porkbun now**; renewing it is a cost you already carry, not a new one.

## 9. Operational complexity

| Accounts | GitHub (existing), Cloudflare (existing), **Render** and **Neon** (new, no card, two-factor authentication on both) |
|---|---|
| Updating the lab | Merge into `main`: Render builds and deploys it; a failed build leaves the running version live |
| Schema changes | Run `tools.cloud_db migrate` from the laptop **before** merging code that needs the new schema |
| Weekly | Backup from the laptop to `backups\cloud\`, then the offline medium |
| Monthly | Look at Render's usage (hours, traffic) and Neon's (CU-hours, storage) |
| Nothing to restart by hand | Neon never pauses for inactivity; Render wakes by itself on the next visit |

## 10. Phase 1 results (7 November 2026, on the laptop, no account)

**Done:** the code changes, not yet committed, with 36 new tests (`tests/test_cloud_free.py`):

| Change | Where |
|---|---|
| TLS to the database (`POSTGRES_SSLMODE`, `POSTGRES_SSLROOTCERT`), secrets folder (`SECRETS_DIR`), idle connections closed (`DB_POOLING=false`) | `backend/app/config.py`, `backend/app/db.py` |
| Anchors in a separate, insert-only database (`ANCHOR_DB_*`); the lab keeps its file | `backend/app/anchor_store.py`, `backend/app/audit.py`, `infra/render/anchor_store.sql` |
| Cloudflare Access token checked by the app (`CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUDIENCES`) | `backend/app/access_gate.py`, `/internal/access-check` in `permissions.py` |
| One-container image, its Nginx and process starter; Render blueprint | `infra/render/`, `render.yaml` |
| *Check a file* says plainly there is no antivirus (`DASHBOARD_ANTIVIRUS=off`) | `frontend/dashboard/logic.py`, `views.py` |
| Migrations and checks from the laptop only | `tools/cloud_db.py` |
| The fit test | `tools/cloud_fit_test.py` |

**Fit test** (`tools.cloud_fit_test`): the image with the free service's limits (`--memory 512m --memory-swap
512m --cpus 0.1`), against two throw-away PostgreSQL 17 databases with verified TLS and owners that are not
superusers. **`Fit test: PASS`, 16 of 16:**

| Check | Seen |
|---|---|
| Migrations to head, and `anchor_store.sql`, by owners that are not superusers | passed |
| `/health` through Nginx / dashboard ready | 29.0 s / 31.4 s after the container started |
| Gate: `/dashboard/` and `/guard/reports` without a token, and with a forged one | 403 |
| Gate: `/docs`, `/auth/login`, `/internal/access-check` from outside | 404 |
| Sign-in (Argon2id) / upload of six tables (1,000 sites, 16,384 rows) / validation run (491 issues) | 1.7 s / 2.8 s / 1.8 s |
| Audit chain anchored to the separate store by the jobs | 2 anchors, chain valid |
| Peak memory / afterwards | **311 MB** / 210 MB of 512 MB; never out of memory |

Also: `pytest` 791 passed, 14 skipped; `tools.security_scan` (Bandit, gitleaks) PASS. Changed after the test, not
in the code: the recommended anchor store (Neon instead of Supabase) and `UPLOAD_MAX_MB=20` in `render.yaml`.

**Not shown by this test, to see later:** memory with several browser sessions and with a 20 MB upload; Render's
real CPU share and wake-up time; TLS to the real Neon hosts; whether Neon's owner may CREATE ROLE.

## 11. Next steps (nothing done without your go-ahead)

| Phase | What | Check before going on |
|---|---|---|
| 0 | Approval of Information Security and the supervisor, naming Render, Neon and Cloudflare, and accepting: on-demand availability, no antivirus in the cloud copy, the database on the internet | Written OK recorded here |
| 1 | **Done** (section 10). Commit it yourself on its own branch | `pytest`, `security_scan`, fit test PASS |
| 2 | Accounts, created by you: Neon, Render (GitHub access to this repository only). **No payment method**; two-factor authentication on | Billing pages show the Free plan and no card |
| 3 | Rehearsal on a throw-away Neon project: migrations, data-only restore, all checks; the `backup` command built and tried; a 20 MB upload and a few browser sessions in the fit test | Everything verified |
| 4 | The real move: the laptop's lab frozen, data copied and checked, Render service from `render.yaml`, secrets entered by hand, custom domain, `onrender.com` disabled, the laptop's tunnel disabled; cache rule for `/dashboard/static/` | Direct requests refused; the address through Access works |
| 5 | Production tests with the laptop **off**; wake time; each role; an upload; *Check a file* wording; a commit to `main` deploys | Each recorded as a TC- |
| 6 | Documents: DC- entry, threat model (database on the internet, no antivirus, provider terms), runbook, `web_access.md`, worklog | — |

**Way back at any time:** the laptop's lab and data are never changed. Disabling the Render service and
re-enabling the laptop's tunnel restores today's set-up.

## Sources (read 7 November 2026)

* Render: [free](https://render.com/docs/free), [compute plans](https://render.com/docs/compute-plans), [outbound bandwidth](https://render.com/docs/outbound-bandwidth), [environment variables and secret files](https://render.com/docs/configure-environment-variables), [docker](https://render.com/docs/docker), [custom domains](https://render.com/docs/custom-domains), [logging](https://render.com/docs/logging), [pricing](https://render.com/pricing)
* Neon: [pricing](https://neon.com/pricing), [plans](https://neon.com/docs/introduction/plans), [Free plan FAQ](https://neon.com/faqs/free-plan-limits-and-quotas), [scale to zero](https://neon.com/docs/introduction/scale-to-zero), [history window](https://neon.com/docs/introduction/history-window), [backup and restore](https://neon.com/docs/guides/backup-restore), [IP Allow](https://neon.com/docs/introduction/ip-allow), [connect securely](https://neon.com/docs/connect/connect-securely), [compatibility](https://neon.com/docs/reference/compatibility)
* Supabase: [pricing](https://supabase.com/pricing), [billing](https://supabase.com/docs/guides/platform/billing-on-supabase), [backups](https://supabase.com/docs/guides/platform/backups), [cost control](https://supabase.com/docs/guides/platform/cost-control), [upgrading and pausing](https://supabase.com/docs/guides/platform/upgrading), [connecting](https://supabase.com/docs/guides/database/connecting-to-postgres), [SSL](https://supabase.com/docs/guides/platform/ssl-enforcement)
* Cloudflare: [Zero Trust plans](https://www.cloudflare.com/plans/zero-trust-services/), [account limits](https://developers.cloudflare.com/cloudflare-one/account-limits/), [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/), [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)
* Scanning: [VirusTotal public vs premium API](https://docs.virustotal.com/reference/public-vs-premium-api), [MalwareBazaar API](https://bazaar.abuse.ch/api/), [abuse.ch terms](https://abuse.ch/terms-of-use/)
* Ruled out (first version): [Hugging Face Spaces](https://huggingface.co/docs/hub/en/spaces-overview), [Vercel cron](https://vercel.com/docs/cron-jobs/usage-and-pricing), [Fly.io trial](https://fly.io/docs/about/free-trial/), [Streamlit Community Cloud](https://docs.streamlit.io/deploy/streamlit-community-cloud/manage-your-app)
