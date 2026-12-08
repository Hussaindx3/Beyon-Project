# Web access through Cloudflare (invited e-mails only)

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Part of** | D12 Handover package (`docs/handover/README.md`) |
| **Version** | 1.5 draft, 9 November 2026 (the tunnel ends on the Azure server, `ranguard-azure`; the laptop's tunnel disabled; the gate as it is since 29 October; the token rule, F-38; sections 1, 2a, 4 to 7) · 1.4, 1 November 2026 (the installer for testers is RAN Guard 1.5.0, with the checks of DC-51) · 1.3, 31 October 2026 (RAN Guard on testers' own computers, section 8, DC-50) · 1.2, 29 October 2026 (the tunnel's door serves the dashboard only, DC-48) · 1.1, 28 October 2026 (the route moved to the tunnel's own door, port 8444, and tried on the laptop, TC-43) · 1.0, 28 October 2026 (set-up and first tests of 27 October recorded) |
| **For** | The lab's Admin (the student), and the people he invites |
| **Approval** | The written approval of Information Security covers Tailscale only (`remote_access.md`). Web access was asked for on 28 October 2026 (one-page request: what, who, until 31 December 2026, the controls below). The Access policy in use since 29 October is named *Any e-mail (approved 29 Oct)*; the approval it names (date, approved by, conditions) is to be recorded here. Hosting on Azure needs its own written OK, **pending** (`DEPLOYMENT.md`, phase B). The approvals themselves are not kept in the repository |

Invited people open the dashboard in their browser at `https://lab.ranguard.tech/dashboard/`, with nothing to
install. **Cloudflare Access** asks for an e-mail and a one-time code before any page of the lab is reached; a
**Cloudflare Tunnel** carries the visitor to the lab's server on Azure (since 9 November 2026; the laptop before),
which dials out to Cloudflare and opens no web port. `https://ranguard.tech/dashboard/` is the same lab.
Docker still publishes Nginx on `127.0.0.1` only (SR-08). The lab holds **synthetic data only** (DC-42).

## 1. How it works

```
browser ──HTTPS──► Cloudflare Access: lab.ranguard.tech
                     │  a one-time code to the e-mail typed (policy "Any e-mail (approved 29 Oct)"); then the lab's sign-in
                     ▼
                   Cloudflare Tunnel ◄── cloudflared on the Azure server (a system service, dials out, no inbound port)
                     │  HTTPS inside the server (the lab's own certificate, not verified)
                     ▼
                   Nginx on 127.0.0.1:8444, the tunnel's own door (headers, limits; the visitor's address from Cloudflare)
                     ▼
                   API and dashboard (the lab's own sign-in, roles, lockout, audit log)
```

| Control | What it gives |
|---|---|
| Cloudflare Access, One-time PIN only | Until 29 Oct the policy *Invited only* (Allow, Emails): a code only to a listed address (seen 27 Oct). Since 29 Oct the policy *Any e-mail (approved 29 Oct)*: Allow, Include *Everyone*, 24-hour session (seen 9 Nov). A visitor proves a mailbox; the lab's sign-in is then the lock that decides (T-56) |
| Default deny | An application with no matching policy lets nobody in; RAN Guard's path (`/guard/reports`) is a separate application that only the service token opens (section 8) |
| The lab's own sign-in behind it | A second, independent lock: a personal account, the least role, a temporary first password, lockout after 5 wrong tries, every action in the audit chain |
| Tunnel, not an open port | On the server nothing listens on a public address but SSH, open to the student's own address only (`verify_live.sh`: *only SSH on public addresses*, 9 Nov); the tunnel starts with the server |
| Stop switch | On the server (`ssh ran-admin`): `sudo systemctl stop cloudflared` ends all web access at once; visitors get Cloudflare error 1033 and no page of the lab (seen with the laptop's tunnel, 27 Oct) |
| The tunnel's door serves the dashboard only (DC-48), and RAN Guard's reports (DC-50) | `/dashboard/` and `/guard/reports`, nothing else: the rest of the API and its documentation (`/docs`) answer 404 through the web address and stay on the lab's own door (8443), reached only from inside the server |
| Nginx's door for the tunnel, port 444 (`127.0.0.1:8444`) | Only cloudflared on the same machine connects there, so only there is the visitor's address taken from Cloudflare's `CF-Connecting-IP` header (when it is an address); on 8443 the header is ignored. The login limit, the API's limit and the audit log then count each visitor, not "the tunnel" (T-54) |
| Bots blocked on the domain (Search, Agent, Training; chosen at onboarding, to confirm under *Security* > *Bots*) | Search engines and AI crawlers are asked to stay away; the gate stops them anyway |
| Accounts | Cloudflare account with two-factor authentication; the domain at Porkbun in the student's name with WHOIS privacy, the domain lock on and automatic renewal off |

Limits, accepted for a pilot: the server is one VM, with no second one to take over (`DEPLOYMENT.md`, section 9);
Cloudflare decrypts the traffic at its edge (the pages hold synthetic data only) and keeps each login's e-mail,
address, country and time; company and Polytechnic networks may block the new domain (the Polytechnic's web filter
did on 27 Oct, and it was not bypassed).

## 2. What was set up (27 October 2026)

1. **Domain:** `ranguard.tech` bought at Porkbun (no company name in it); automatic renewal off.
2. **Cloudflare:** two-factor authentication on the account; the domain added on the Free plan; Porkbun's default
   records deleted (its parking page and old certificate challenges; to confirm under *DNS* > *Records*: only the
   tunnel's `lab` record); Porkbun DNSSEC switched off, then the nameservers changed to Cloudflare's two.
3. **Zero Trust (Free, up to 50 users):** login method *One-time PIN*; policy *Invited only* (Allow, Include
   Emails: the student's own address, session 8 hours); a self-hosted application for `lab.ranguard.tech` with
   that policy, One-time PIN only, instant authentication on.
4. **Tunnel** `ran-lab-laptop`: `cloudflared` installed from Cloudflare's Windows installer and as a service with
   the command the dashboard shows (it holds the tunnel's token: pasted into an administrator command prompt only,
   never saved, photographed or sent); then made to start by hand only:

   ```
   sc stop cloudflared
   sc config cloudflared start= demand
   ```

5. **Route:** published application `lab.ranguard.tech` to `https://127.0.0.1:8443`, with *No TLS Verify*
   (the lab's certificate is its own; this hop stays inside the laptop).
6. **Web Analytics off (8 December 2026, F-40):** Cloudflare adds its Web Analytics script to every page of a site
   behind it unless told not to; the dashboard's security policy blocked it. *Web Analytics* > `ranguard.tech` >
   *Manage site* > *Real User Measurements (RUM)*: **Disable** > *Update*. The setting appears only after the site
   is added to Web Analytics (*Add a site*, then *Done*). The dashboard's pages also say `no-transform` (DC-71).

## 3. The tunnel's own door (done 28 October 2026, TC-43)

1. `docker compose up --build -d api dashboard proxy`; `docker compose ps` shows the proxy on
   `127.0.0.1:8080`, `127.0.0.1:8443` and `127.0.0.1:8444` only.
2. In the tunnel's **Routes**, `lab.ranguard.tech` was edited: **Service URL** `https://127.0.0.1:8444`, *No TLS
   Verify* kept on. (A space pasted before `https://` was refused as an invalid URL; typed by hand it was accepted.)
3. `.venv\Scripts\python -m tools.exposure_check`: 8444 is a project port. Four new ports of the laptop itself were
   found and explained before they were saved as known (`--save-baseline`): 5357 (Windows network discovery, open to
   the home network), 6463 (Discord), 12680 (Medal, a screen-clip recorder) and 20241 (cloudflared's own metrics,
   on `127.0.0.1`, only while the tunnel runs). Then `Exposure check: PASS`. Close screen recorders during a demo.
4. Through `lab.ranguard.tech`, the API's log showed each device's own public address (the phone's and the
   laptop's), where a sign-in made on the laptop before the tunnel showed Docker's internal `172.19.0.1`. The
   addresses themselves are not written here (personal data).

Planned, not done: *Protect with Access* on the route (cloudflared then checks Cloudflare's signed token itself,
a second check behind the gate).

## 3a. Moved to the Azure server (9 November 2026)

1. A new tunnel, **`ranguard-azure`**, its connector installed on the server as a system service from the admin
   account (`DEPLOYMENT.md`, section 6, step 5). The first tunnel made for the server was deleted a few minutes
   later, before any route was on it: its token had appeared in a chat when a terminal screen was copied (F-38).
2. Both routes, `lab.ranguard.tech` and `ranguard.tech`, deleted from `ran-lab-laptop` (their DNS records went with
   them) and added to `ranguard-azure`, each to `https://127.0.0.1:8444` with *No TLS Verify* (this hop stays inside
   the server). The Access applications are bound to the names and did not change.
3. On the laptop: `sc config cloudflared start= disabled`; `ran-lab-laptop` shows *Down*.
4. *Tunnel health alert* for `ranguard-azure`, by e-mail (down, degraded and back to healthy).
5. Seen: in a new private window, the address asked for an e-mail and a code, then showed the lab's sign-in page,
   served from the server while the laptop's tunnel was down. An ordinary window of the same browser had said
   *That account does not have access* although the policy allows everyone; the cause was not found.

## 4. Every day of use

The server runs day and night; nothing has to be started (`DEPLOYMENT.md`, section 9; runbook section 14).

| Task | Where | Expected |
|---|---|---|
| Is it up? | Cloudflare: the tunnel `ranguard-azure` | *Healthy*; otherwise the health alert has already e-mailed |
| Try it | `https://lab.ranguard.tech/dashboard/` in a private window | Cloudflare asks for an e-mail, then the lab's sign-in |
| Everything checked at once | `ssh ran-lab`, then `cd /opt/ran-lab && infra/cloud/verify_live.sh` | `Live check: PASS` |
| Turn the web access off | `ssh ran-admin`, then `sudo systemctl stop cloudflared` (on again: `start`) | Visitors get error 1033 |

## 5. Inviting a person (only after the approval)

1. **The gate:** nothing to do while the policy is *Any e-mail (approved 29 Oct)*. If it goes back to *Invited
   only*: Zero Trust > *Access controls* > *Policies* > *Invited only* > *Edit* > Include, Emails: add their
   address > *Save*.
2. **Their lab account** (on the server: `ssh ran-lab`, `cd /opt/ran-lab`): a generated password in the laptop's
   clipboard, then `docker compose exec api python -m app.users create --username <name> --role "<role>"
   --temporary` and paste it when asked; the least role they need. Give the password in person.
3. They open the address, enter their e-mail and the code, then sign in and choose their own password.

## 6. Ending access

| When | What |
|---|---|
| One person no longer needs it | Remove their e-mail from *Invited only*; disable their lab account (never delete it) |
| Something looks wrong | `ssh ran-admin`, `sudo systemctl stop cloudflared` at once, then look at the audit log and Cloudflare's *Access authentication logs* |
| End of the server (10 January 2027) | `DEPLOYMENT.md`, section 9: the lab back to a laptop, then the server deleted; the routes go to the laptop's tunnel or a new one. At the end of the pilot: delete the routes, the tunnels and the Access applications; uninstall `cloudflared` |
| The tunnel's token may have leaked | On the server `sudo cloudflared service uninstall` and `history -c`; delete the tunnel in Cloudflare (the token dies with it); make a new one and add both routes again (done once, 9 Nov, F-38) |

## 7. Never

* The tunnel running on the company or Polytechnic network, or any attempt to get around their web filters.
* A wider gate than the approval recorded above. (Until 29 Oct this list said: no e-mail but the student's own,
  and never `Everyone`; the policy *Any e-mail (approved 29 Oct)* replaced that rule, T-56.)
* The tunnel's token, a code or a password in a screenshot, a chat, an e-mail or a file. The install command is
  pasted after a space (kept out of the history) and the screen cleared before anything is copied from it;
  `systemctl status cloudflared` shows the token, `systemctl is-active cloudflared` does not (F-38).
* Two connectors of one tunnel on two machines with two databases (the laptop and the server): visitors would be
  shared between them.
* A Docker port on anything but `127.0.0.1`.

## 8. RAN Guard on a tester's own computer (DC-50)

Testers outside the company may install RAN Guard 1.5.0 (1.4.0 or later) and the browser extension on **their own** computers, with
their consent. Company computers only with the written approval of IT and Information Security. Their reports reach
*Blocked files* while the tunnel runs; meanwhile they wait on the computer.

**Once, in Cloudflare (Zero Trust):**

1. *Access controls* > *Service credentials* > *Service Tokens* > *Create Service Token*: name `ran-guard-reports`,
   duration until the end of the pilot. Cloudflare shows the two lines `CF-Access-Client-Id: ...` and
   `CF-Access-Client-Secret: ...` **once**: paste them into `secrets\cloudflare_access.txt` on the laptop (outside
   Git), never into a chat, an e-mail or a screenshot.
2. *Access controls* > *Applications* > *Add an application* > *Self-hosted*: name `RAN Guard reports`, domain
   `lab.ranguard.tech`, path `guard/reports`; a policy `RAN Guard computers` with action **Service Auth**, Include
   *Service Token* `ran-guard-reports`. Its path is more specific than the dashboard's application, so only the
   service token opens it.

**For each computer (5 minutes):**

1. On the laptop: `.venv\Scripts\python -m tools.enrol_device <computer-name>`; note the token ID it prints.
   Since 9 Nov the lab is on the server, and the tool speaks to `https://127.0.0.1:8443` (planned, not tried):
   free the laptop's port first (`docker compose stop proxy`), then in a second window `ssh -L
   8443:127.0.0.1:8443 ran-lab` and leave it open while the tool runs. The server's Nginx holds the same
   certificate (copied in the move), so the tool trusts it as before.
2. On a USB stick: `RAN-Guard-Setup-1.5.0.exe`, the `extension` folder, `data\devices\<computer-name>.token` and
   `secrets\cloudflare_access.txt`.
3. At that computer, in person: install RAN Guard; load the extension (*Load unpacked*); then
   `"%LOCALAPPDATA%\Programs\RAN Guard\RAN Guard.exe" --connect https://lab.ranguard.tech <computer-name>.token
   system cloudflare_access.txt`.
4. Delete the two files on that computer, on the USB stick, and the token file on the laptop.

**Ending it:** one computer: `tools.enrol_device --revoke <token-id>`; every computer at once: delete the service
token `ran-guard-reports` in Cloudflare. **If reports do not arrive** while the tunnel runs: `guard.log` on that
computer says `waiting=`; check the application's path and policy, and that *Security* > *Bots* > *Bot Fight Mode*
is not stopping RAN Guard (it names itself `RAN-Guard/` and its version, `RAN-Guard/1.5.0`).
