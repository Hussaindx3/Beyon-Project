# Request: host the RAN lab on Render Free and Neon Free (draft, to send)

| | |
|---|---|
| **To** | Information Security; copy: the industry supervisor |
| **From** | Husain Abdulla (202204456), Bahrain Polytechnic CLP student, RAN back-office |
| **Status** | **DRAFT, not sent.** Follows the Oracle Cloud approval (UAE East, Dubai; `DEPLOYMENT.md`, section 5), which could not be used: Oracle had no free capacity in Dubai on 7 November 2026 (four attempts, each "Out of host capacity") |
| **Plan in full** | `HOSTING_OPTIONS.md` (sections 3 to 9) |

## What is asked

Permission to run the existing lab ("A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and
Anomaly Detection") on **Render's free web service** with its database on **Neon's free PostgreSQL**, instead of my
laptop, from approval until **31 December 2026**, so that invited testers can use the dashboard when my laptop is
off.

This is **not** the set-up already approved. Compared with the Oracle VM, it **moves the data to Europe**, puts
**the database on the internet**, has **no antivirus**, and **sleeps when unused**. Each point is below, so the
decision can be made on them. If Oracle capacity in Dubai becomes available, I will go back to the approved Oracle
plan and close this one.

## What changes, and what does not

| | Today (laptop) | Approved (Oracle, Dubai), not available | Requested (Render + Neon) |
|---|---|---|---|
| Data | **Synthetic only** | Synthetic only | **Unchanged: synthetic only.** No real data, ever, without a separate approval |
| Where the data is | Bahrain (laptop) | UAE (Dubai) | **Germany (Frankfurt)**: Render's and Neon's nearest regions; neither offers a Gulf region |
| Who can reach the dashboard | Invited e-mails through Cloudflare Access (one-time PIN), then the lab's own sign-in | Unchanged | **Unchanged**. The service also checks Cloudflare Access's signed token itself, and Render's own `onrender.com` address is switched off |
| Database | Internal Docker network, never on the internet | Unchanged | **On the internet** (Neon), reachable only with TLS (certificate checked) and strong passwords. **No IP allow list** on Neon's free plan |
| Audit anchors | A file on the laptop | Unchanged | A **second, separate Neon database** and account that can only add and read anchors (a trigger refuses changes and deletions) |
| Keys and passwords | Docker secret files on the laptop; offline copy | Docker secret files on the VM | Render's secret files; the laptop's copy; the offline copy. **Never at Neon**: Neon holds only encrypted serial numbers and seals. The database administrator password stays on the laptop |
| Antivirus (ClamAV) on *Check a file* | In place | In place | **Removed** (it needs more memory than the free service has). The file checks without an antivirus stay, and the page says that no antivirus scan was made |
| Audit chain, integrity seals, encryption of serial numbers | In place | Unchanged | **Unchanged** (same code) |
| Container hardening | Read-only containers, no Linux capabilities, separate networks | Unchanged | **Weaker**: Render does not allow these settings; the lab runs as a non-root user in one container |
| Availability | While the laptop is on | 24/7, best effort | **On demand**: sleeps after 15 minutes unused; the next visitor waits about 2 minutes. Hourly checks run only while awake (and at once on waking) |
| Uploads | Up to 100 MB | Unchanged | **Up to 20 MB** (512 MB of memory) |
| Backups | Monthly restore drill on the laptop | Daily on the VM | Neon: 6-hour restore window and 1 snapshot; **a weekly backup taken from the laptop** |
| Cost | — | $0 | **$0.** No payment method is added to Render or Neon, so nothing can be charged; reaching a free limit stops the service until the next month |

## Controls

* **Stop switch:** suspending the Render service, or the Cloudflare Access application, ends all web access at once.
* **Accounts:** Render and Neon in my name, each with two-factor authentication, **no payment method**. Render is
  given access to this one GitHub repository only.
* **Code** comes only from the project's private GitHub repository, through pull requests and the automatic tests;
  Render builds what is merged, and a failed build leaves the running version live.
* **The service refuses to start** without TLS with a checked certificate to both databases and without Cloudflare
  Access's settings.
* **Monitoring:** Render's logs (7 days), the lab's own audit log, and its integrity checks on every wake.

## Risks I accept, and ask you to accept

1. **Data outside the Gulf**, held by two more providers (Render, Neon). Acceptable for synthetic data only.
2. **The database is reachable from the internet** (TLS and passwords only, no IP allow list). A new threat for the
   threat model (`docs/threat_model.md`), to be added when approved.
3. **No antivirus** in the cloud copy: known malware that uses none of the techniques the file checks look for is
   not detected. Files that matter are checked on the laptop's lab, which keeps ClamAV.
4. **Weaker container hardening** and the API and jobs sharing one container's keys.
5. **Not 24/7, no guarantee**: Render says free services may restart at any time and are not for production.
6. **Up to a week of changes** could be lost beyond Neon's 6-hour restore window (weekly backup).

## What the approver receives with this request

1. This page.
2. `HOSTING_OPTIONS.md` (the full plan and the providers' terms) and `docs/threat_model.md`.
3. The answers to decide: **yes or no**, and **any conditions** (for example: the list of invited e-mails, no
   uploads of anything but synthetic data, the end date).

## The e-mail (ready to paste)

> **Subject:** Approval request: RAN lab on Render and Neon free plans (synthetic data only, until 31 Dec 2026)
>
> Dear Information Security team,
>
> Thank you for approving the RAN Data Security lab on Oracle Cloud in UAE East (Dubai). Unfortunately Oracle has
> had no free capacity in Dubai: every attempt to create the server on 7 November failed with "Out of host
> capacity", and Dubai has only one data centre to try.
>
> As an alternative, I would like to ask for approval to run the same lab on Render's free web service with its
> database on Neon's free PostgreSQL, both in Frankfurt, Germany, until 31 December 2026. The lab still holds
> synthetic data only, keeps Cloudflare Access with one-time PINs for invited e-mails, the lab's own sign-in, the
> tamper-evident audit log, the integrity seals and the encryption of serial numbers, and costs nothing.
>
> It differs from the approved Oracle set-up in four ways I would like you to weigh: the data would be in Germany;
> the database would be reachable from the internet (TLS with a checked certificate and strong passwords, no IP
> allow list); there would be no ClamAV antivirus in the cloud copy (the laptop's lab keeps it); and the service
> sleeps when unused, so the first visitor waits about two minutes. The one-page request with all differences and
> risks is attached.
>
> I would be grateful for your decision (approval, or not) and any conditions you set. If Oracle capacity in Dubai
> becomes available, I will return to the approved Oracle plan.
>
> Kind regards,
> Husain Abdulla (202204456), Bahrain Polytechnic CLP student, RAN back-office

Send it to the same Information Security contact who approved the Oracle request, with a copy to the industry
supervisor.

## End of the pilot (31 December 2026)

The Render service, both Neon projects, the Cloudflare Access application for it and the Render access to GitHub
are deleted; the last weekly backup is kept offline as for the laptop's. The decision (date, approver,
conditions) is recorded in `HOSTING_OPTIONS.md`, section 11, step 0.
