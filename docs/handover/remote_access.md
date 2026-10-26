# Access for invited devices (private tailnet)

| | |
|---|---|
| **Project** | A Cybersecurity-Driven Framework for RAN Database Data Quality, Integrity and Anomaly Detection |
| **Part of** | D12 Handover package (`docs/handover/README.md`) |
| **Version** | 1.0 draft, 25 October 2026 (procedure; first run on the laptop still to be recorded) |
| **For** | The lab's Admin (the student), and the people he invites |
| **Approval** | Written approval of Information Security for this method (Tailscale on the lab laptop and on each invited device): date, approved by and scope to be recorded here. The approval itself is not kept in the repository |

Invited people open the dashboard and the API from their own computers, and RAN Guard on their computers sends
its blocked files to the lab, through **Tailscale**: a private network (a "tailnet") that only invited devices
join. Nothing is opened to the company network or the internet, and the lab keeps its design: Docker
publishes Nginx on the laptop itself (`127.0.0.1`) only (SR-08). The lab holds **synthetic data only**.

## 1. How it works

```
invited browser or RAN Guard ──(Tailscale, encrypted)──► tailscale serve, port 8443 on the laptop's tailnet address
                                                              │  HTTPS, Let's Encrypt certificate for <laptop>.<tailnet>.ts.net
                                                              ▼
                                                         Nginx on 127.0.0.1:8443 (unchanged: headers, limits)
                                                              ▼
                                                         API and dashboard (sign-in, roles, audit log)
```

| Control | What it gives |
|---|---|
| `tailscale serve`, **never** `tailscale funnel` | Port 8443 answers inside the tailnet only; Funnel would open it to the whole internet, and the check below fails if it is on |
| Sharing the laptop only (Tailscale "Share") | An invited person reaches this one machine, nothing else of the tailnet |
| The tailnet policy (section 3) | Invited people reach port 8443 of the laptop and no other port (the default policy lets them reach every port) |
| Let's Encrypt certificate for the tailnet name | A padlock in every browser, no warning to click through; RAN Guard trusts only Let's Encrypt's two roots and checks the name |
| Docker still on `127.0.0.1` | Nginx stays the only door; nothing else of the lab is reachable |
| Each person's own lab account | The same sign-in, roles, lockout and audit log as on the laptop |

Limits, accepted for a pilot: the laptop must be on and connected; behind Docker Desktop, Nginx sees every
remote person as one client, so the per-client limits count them together and the audit log does not show
their tailnet address (Tailscale passes it in `X-Forwarded-For`, which Nginx overwrites on purpose); the
laptop's name is published in the public Certificate Transparency logs with its certificate, so it is a
neutral name (`ran-lab`), never a person's name.

## 2. Set-up on the lab laptop (once)

1. Install Tailscale for Windows from `tailscale.com/download` and sign in with the account the approval names.
2. Name the laptop `ran-lab`: admin console > *Machines* > the laptop > *...* > *Edit machine name*.
3. Admin console > *DNS*: **MagicDNS** on, and **HTTPS Certificates** enabled.
4. Admin console > *Access controls*: the policy of section 3, with the laptop's address from `tailscale ip -4`.
5. After pulling this change, restart the proxy once (Nginx now passes the host with its port to the
   dashboard): `docker compose restart proxy`.
6. Serve the lab inside the tailnet (Command Prompt; as administrator if Tailscale asks):

   ```
   tailscale serve --bg --https=8443 https+insecure://localhost:8443
   tailscale serve status
   ```

   The status must show `https://ran-lab.<tailnet>.ts.net:8443 (tailnet only)` and `proxy https+insecure://localhost:8443`.
   (`https+insecure` is only the last hop on the laptop itself, to Nginx's own lab certificate.)
7. Check everything: `.venv\Scripts\python -m tools.remote_access_check` must end with `Remote access: PASS`.
8. Open `https://ran-lab.<tailnet>.ts.net:8443/dashboard/` on the laptop: a padlock, then sign in.

## 3. The tailnet policy

Replace the default policy (which lets every device and every invited person reach every port) with:

```json
{
  "hosts": {
    "ran-lab": "100.x.y.z"
  },
  "acls": [
    {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]},
    {"action": "accept", "src": ["autogroup:shared"], "dst": ["ran-lab:8443"]}
  ]
}
```

The first rule keeps your own devices working together; the second gives invited people (who accepted a
share) port 8443 of the lab laptop, and nothing else.

## 4. Inviting a person

1. **Their lab account** (on the laptop): put a generated password in the clipboard, then
   `docker compose exec api python -m app.users create --username <name> --role "<role>" --temporary` and paste it
   when asked (the least role they need; an Intern to try the link). Tell them the password in person; they
   choose their own at the first sign-in. One account per person, never shared.
2. **The share**: admin console > *Machines* > `ran-lab` > *...* > *Share* > by e-mail.
3. **On their computer**: they install Tailscale, sign in with their own account and accept the share.
4. They open `https://ran-lab.<tailnet>.ts.net:8443/dashboard/`, with the full name (the short name `ran-lab`
   does not work outside your tailnet).
5. **The access test**, on their computer (PowerShell), recorded in the work log:

   ```
   Test-NetConnection ran-lab.<tailnet>.ts.net -Port 8443     # TcpTestSucceeded : True
   Test-NetConnection ran-lab.<tailnet>.ts.net -Port 445      # False
   Test-NetConnection ran-lab.<tailnet>.ts.net -Port 3389     # False
   ```

## 5. RAN Guard on an invited computer

1. Install `RAN-Guard-Setup-1.3.1.exe` on it (no administrator rights needed).
2. On the laptop, an Admin enrols that computer by its name: `.venv\Scripts\python -m tools.enrol_device
   <computer-name>`. The device token goes into `data\devices\<computer-name>.token` (outside Git), never on
   the screen; the output shows its token ID and the command for the next step.
3. Take the token file and `packaging\letsencrypt_roots.pem` (public) to that computer on a USB stick, in person.
4. There: `"%LOCALAPPDATA%\Programs\RAN Guard\RAN Guard.exe" --connect https://ran-lab.<tailnet>.ts.net:8443
   <computer-name>.token letsencrypt_roots.pem`
5. Delete the token file there, on the USB stick and on the laptop. RAN Guard keeps the token encrypted with
   that Windows user's key (DPAPI). Never send a token by e-mail or chat.
6. Test: scan a harmless sample there (`link_script.xlsx` from `tools.make_link_samples`): BLOCKED, and the
   report appears on *Blocked files* with that computer's name.

## 6. Ending access

| When | What |
|---|---|
| Someone no longer needs access | Revoke the share (admin console > *Machines* > `ran-lab` > *Share* > *Revoke invite*); disable their lab account (never delete it); `.venv\Scripts\python -m tools.enrol_device --revoke <token-id>` for their computer |
| The pilot ends, or something looks wrong | `tailscale serve reset`: the lab is on the laptop only again, at once |
| The laptop is lost | Remove it from the tailnet in the admin console; replace the lab's keys and passwords (runbook, section 6) |

## 7. Never

* `tailscale funnel`, in any form: it puts the lab on the internet.
* Change `docker-compose.yml` to publish a port on `0.0.0.0` or the laptop's network address.
* Real Batelco data, shared accounts, or a password or token sent by e-mail or chat.
* Use the method beyond what the written approval allows.
