# Request: host the RAN lab on Oracle Cloud Always Free (draft, to send)

| | |
|---|---|
| **To** | Information Security; copy: the industry supervisor |
| **From** | Husain Abdulla (202204456), Bahrain Polytechnic CLP student, RAN back-office |
| **Status** | **DRAFT, not sent.** Adds to the web-access request of 28 October 2026 (`web_access.md`), which is still awaiting a decision |
| **Plan in full** | `DEPLOYMENT.md` |

## What is asked

Permission to run the existing lab ("A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and
Anomaly Detection") on **one Oracle Cloud Infrastructure "Always Free" virtual machine** instead of my laptop, from
approval until **31 December 2026**, so that invited testers can use the dashboard when my laptop is off.

**Please also choose the region**, because it is fixed when the account is created and cannot be changed:
UAE East (Dubai), UAE Central (Abu Dhabi), Saudi Arabia West (Jeddah) or Saudi Arabia Central (Riyadh).
**Recommended: UAE East (Dubai)**, then Saudi Arabia West (Jeddah): both are Gulf regions near Bahrain and among
Oracle's longest-running in the Middle East. Whether free capacity is available there is only known when the
VM is created; if it is not, I will ask before using another region.

## What changes, and what does not

| | Today (laptop) | Requested (Oracle VM) |
|---|---|---|
| Data | **Synthetic only**; no Batelco data | **Unchanged: synthetic only.** No real data, ever, without a separate approval |
| Who can reach it | Invited e-mails through Cloudflare Access (one-time PIN), then the lab's own sign-in | **Unchanged** |
| Network exposure | No inbound port; Cloudflare Tunnel dials out | No inbound web port (same tunnel design). **SSH (port 22, keys only) open** while setting up; afterwards closed and replaced by Oracle's Bastion service |
| Database | On an internal Docker network, never on the internet | **Unchanged** |
| Keys and passwords | Docker secret files on the laptop; offline copy | Docker secret files on the VM; offline copy; never in GitHub or e-mail |
| Antivirus (ClamAV), audit chain, integrity seals, encryption of serial numbers | In place | **Unchanged** (same software) |
| Backups | Monthly restore drill on the laptop | Daily on the VM, weekly copy back to the laptop, monthly restore drill |
| Availability | Only while the laptop is on | 24/7, best effort (free tier, no service-level agreement) |
| Cost | — | **$0** (Always Free; the account is never upgraded to a paid plan) |

## Controls

* **Stop switch:** `sudo systemctl stop cloudflared` on the VM, or deleting the tunnel in Cloudflare, ends all web
  access at once (as today).
* **Accounts:** the Oracle account in my name, with multi-factor authentication; no payment plan.
* **Code** comes only from the project's private GitHub repository, through a read-only deploy key; changes go
  through pull requests.
* **Host:** Ubuntu 24.04 with automatic security updates; Oracle's own firewall (SSH only); Docker containers
  read-only, without Linux capabilities, with memory limits (as on the laptop).
* **Monitoring:** Cloudflare tunnel-health e-mails; Oracle instance metrics; the lab's own audit log and hourly
  integrity checks.

## Risks I accept, and ask you to accept

1. **Oracle hosts the machine**, so Oracle as the provider could reach its disk, as with any cloud server.
   Acceptable for synthetic data only.
2. **No guarantee:** Oracle may reclaim a free VM it considers idle (all of CPU, network and memory under 20% for a
   week). The VM is sized so that memory stays above that, and backups leave the VM every week.
3. **SSH reachable from the internet** during setting up (keys only, no passwords), until it is replaced by Bastion.
4. **A card is needed** to open the Oracle account (identity check, $1 authorised and reversed); it is not charged
   unless the account is upgraded, which it will not be.

## What the approver receives with this request

1. This page.
2. `DEPLOYMENT.md` (the full plan, with every command) and `docs/threat_model.md` (the lab's threats and controls).
3. The answers to decide: **yes or no**, **the region**, **any conditions** (for example: SSH closed after set-up,
   the list of invited e-mails, the end date).

## The e-mail (ready to paste)

> **Subject:** Approval request: RAN lab on Oracle Cloud Always Free (synthetic data only, until 31 Dec 2026)
>
> Dear Information Security team,
>
> Further to my web-access request of 28 October for the RAN Data Security lab, I would like to ask for approval
> to run the same lab on one Oracle Cloud "Always Free" virtual machine instead of my laptop, so that the invited
> testers can use the dashboard when my laptop is off. The lab holds synthetic data only and keeps every control
> it has today: Cloudflare Access with one-time PINs for invited e-mails, the lab's own sign-in, the database on
> an internal network only, ClamAV, the tamper-evident audit log and encrypted serial numbers. It costs nothing,
> and it ends on 31 December 2026 when the VM, its backups and the tunnel are deleted.
>
> The one-page request is attached, with the full plan. I would be grateful for your decision on: (1) approval,
> (2) the region (I recommend UAE East, Dubai), and (3) any conditions you set.
>
> Kind regards,
> Husain Abdulla (202204456), Bahrain Polytechnic CLP student, RAN back-office

Send it to the Information Security contact who decided the Tailscale request (`remote_access.md`; the name is
not kept in the repository), with a copy to the industry supervisor.

## End of the pilot (31 December 2026)

The VM, its backups, the tunnel and its route, and the GitHub deploy key are deleted; the last backup is kept
offline as for the laptop's. The decision (date, approver, conditions) is recorded in `DEPLOYMENT.md`, section 5.
