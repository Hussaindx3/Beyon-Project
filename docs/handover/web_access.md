# Web access through Cloudflare (invited e-mails only)

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Part of** | D12 Handover package (`docs/handover/README.md`) |
| **Version** | 1.4 draft, 1 November 2026 (the installer for testers is RAN Guard 1.5.0, with the checks of DC-51) · 1.3, 31 October 2026 (RAN Guard on testers' own computers, section 8, DC-50) · 1.2, 29 October 2026 (the tunnel's door serves the dashboard only, DC-48) · 1.1, 28 October 2026 (the route moved to the tunnel's own door, port 8444, and tried on the laptop, TC-43) · 1.0, 28 October 2026 (set-up and first tests of 27 October recorded) |
| **For** | The lab's Admin (the student), and the people he invites |
| **Approval** | The written approval of Information Security covers Tailscale only (`remote_access.md`). Web access was asked for on 28 October 2026 (one-page request: what, who, until 31 December 2026, the controls below); date, approved by and conditions to be recorded here. Until then, only the student's own e-mails are on the list. The approval itself is not kept in the repository |

Invited people open the dashboard in their browser at `https://lab.ranguard.tech/dashboard/`, with nothing to
install. **Cloudflare Access** stops everyone whose e-mail is not on the list before any page of the lab is
reached; a **Cloudflare Tunnel** carries the rest to the laptop, which dials out to Cloudflare and opens no port.
Docker still publishes Nginx on `127.0.0.1` only (SR-08). The lab holds **synthetic data only** (DC-42).

## 1. How it works

```
browser ──HTTPS──► Cloudflare Access: lab.ranguard.tech
                     │  a one-time code to the e-mails on "Invited only" only; everyone else refused (default deny)
                     ▼
                   Cloudflare Tunnel ◄── cloudflared on the laptop (a Windows service, dials out, no inbound port)
                     │  HTTPS inside the laptop (the lab's own certificate, not verified)
                     ▼
                   Nginx on 127.0.0.1:8444, the tunnel's own door (headers, limits; the visitor's address from Cloudflare)
                     ▼
                   API and dashboard (the lab's own sign-in, roles, lockout, audit log)
```

| Control | What it gives |
|---|---|
| Cloudflare Access, policy *Invited only* (Allow, Emails), One-time PIN only | A code is e-mailed only to a listed address; for any other address the page says the same ("a code has been emailed") but none is sent, so the list cannot be guessed (seen 27 Oct) |
| Default deny, 8-hour session | An application with no matching policy lets nobody in; a visitor enters a new code every 8 hours |
| The lab's own sign-in behind it | A second, independent lock: a personal account, the least role, a temporary first password, lockout after 5 wrong tries, every action in the audit chain |
| Tunnel, not an open port | Nothing listens on the laptop's network or the router; the tunnel starts by hand (`start= demand`), on the home network only |
| Stop switch | `sc stop cloudflared` ends all web access at once; visitors get Cloudflare error 1033 and no page of the lab (seen 27 Oct) |
| The tunnel's door serves the dashboard only (DC-48), and RAN Guard's reports (DC-50) | `/dashboard/` and `/guard/reports`, nothing else: the rest of the API and its documentation (`/docs`) answer 404 through the web address and stay on the laptop's own door (8443) |
| Nginx's door for the tunnel, port 444 (`127.0.0.1:8444`) | Only cloudflared on the laptop connects there, so only there is the visitor's address taken from Cloudflare's `CF-Connecting-IP` header (when it is an address); on 8443 the header is ignored. The login limit, the API's limit and the audit log then count each visitor, not "the laptop" (T-54) |
| Bots blocked on the domain (Search, Agent, Training; chosen at onboarding, to confirm under *Security* > *Bots*) | Search engines and AI crawlers are asked to stay away; the gate stops them anyway |
| Accounts | Cloudflare account with two-factor authentication; the domain at Porkbun in the student's name with WHOIS privacy, the domain lock on and automatic renewal off |

Limits, accepted for a pilot: the laptop must be on and at home; Cloudflare decrypts the traffic at its edge (the
pages hold synthetic data only) and keeps each login's e-mail, address, country and time; company and Polytechnic
networks may block the new domain (the Polytechnic's web filter did on 27 Oct, and it was not bypassed).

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

## 4. Every day of use (home network only)

| Task | Command (administrator command prompt) | Expected |
|---|---|---|
| Docker Desktop started, lab up | `docker compose ps` | Every service `Up` or `healthy` |
| Turn on | `sc start cloudflared` | `RUNNING`; the tunnel *Healthy* in Cloudflare |
| Try it | `https://lab.ranguard.tech/dashboard/` in a private window | Cloudflare asks for an e-mail, then the lab's sign-in |
| Turn off when done or leaving home | `sc stop cloudflared` | Visitors get error 1033 |

## 5. Inviting a person (only after the approval)

1. **The gate:** Zero Trust > *Access controls* > *Policies* > *Invited only* > *Edit* > Include, Emails: add
   their address > *Save*.
2. **Their lab account** (on the laptop, as in `remote_access.md`, section 4): a generated password in the
   clipboard, then `docker compose exec api python -m app.users create --username <name> --role "<role>"
   --temporary` and paste it when asked; the least role they need. Give the password in person.
3. They open the address, enter their e-mail and the code, then sign in and choose their own password.

## 6. Ending access

| When | What |
|---|---|
| One person no longer needs it | Remove their e-mail from *Invited only*; disable their lab account (never delete it) |
| Something looks wrong | `sc stop cloudflared` at once, then look at the audit log and Cloudflare's *Access authentication logs* |
| End of the pilot (31 December 2026) | Delete the route, the tunnel and the Access application; uninstall `cloudflared` |
| The tunnel's token may have leaked | Delete the tunnel in Cloudflare (the token dies with it) and make a new one |

## 7. Never

* The tunnel running on the company or Polytechnic network, or any attempt to get around their web filters.
* Any e-mail other than the student's own on the list before the written approval.
* `Everyone`, or *Emails ending in* a public domain (such as `@gmail.com`), in a policy.
* The tunnel's token, a code or a password in a screenshot, a chat, an e-mail or a file.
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
